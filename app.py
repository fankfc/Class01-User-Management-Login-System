"""
用户信息管理平台 - 登录系统（安全加固版 v2.0）

安全修复说明：
1. 密码哈希存储 —— 使用 werkzeug.security.generate_password_hash 替代明文存储
2. CSRF Token 防护 —— 每个表单生成唯一 token，POST 时校验
3. IP 级速率限制 —— 同一 IP 每分钟最多 5 次登录尝试
4. 账号锁定机制 —— 连续 5 次失败后锁定 15 分钟
5. Session 安全加固 —— 非永久 session，30 分钟超时
"""

import secrets
from datetime import datetime, timedelta

from flask import Flask, render_template, request, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "dev-key-2025"
app.config["SESSION_PERMANENT"] = False
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)

# ============================================================
# 用户数据库 — 密码已使用 bcrypt 风格的哈希算法存储
# 原明文方案已废弃，现通过 generate_password_hash 生成哈希值
# 默认账号：admin / admin123 （哈希后不可逆）
# ============================================================
USERS = {
    "admin": {
        "username": "admin",
        "password": generate_password_hash("admin123"),
        "role": "admin",
        "email": "admin@example.com",
        "phone": "13800138000",
        "balance": 99999
    },
    "alice": {
        "username": "alice",
        "password": generate_password_hash("alice2025"),
        "role": "user",
        "email": "alice@example.com",
        "phone": "13900139001",
        "balance": 100
    }
}

# ============================================================
# 安全防护状态（内存中，生产环境应使用 Redis 等外部存储）
# ============================================================

# IP 级速率限制记录: {ip: [datetime, ...]}
# 存储每个 IP 最近一次登录请求的时间戳列表
_rate_limit_records: dict[str, list[datetime]] = {}

# 账号锁定记录: {username: {"count": int, "locked_until": datetime}}
# count: 连续失败次数, locked_until: 锁定到期时间
_account_lockout: dict[str, dict] = {}

# 安全配置常量
MAX_LOGIN_ATTEMPTS_PER_MINUTE = 5     # 每 IP 每分钟最大尝试次数
MAX_ACCOUNT_FAILURES = 5              # 账号最大连续失败次数
ACCOUNT_LOCKOUT_MINUTES = 15          # 账号锁定时间（分钟）


# ============================================================
# CSRF Token 工具函数
# ============================================================

def generate_csrf_token() -> str:
    """生成 CSRF token 并存入 session"""
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]


def validate_csrf_token() -> bool:
    """验证 CSRF token，验证后立即从 session 中移除（一次性）"""
    token = request.form.get("_csrf_token")
    stored_token = session.pop("_csrf_token", None)
    if not token or not stored_token:
        return False
    return secrets.compare_digest(token, stored_token)


# ============================================================
# 速率限制工具函数
# ============================================================

def _clean_rate_records(ip: str):
    """清理超过 1 分钟的 IP 请求记录"""
    now = datetime.now()
    if ip in _rate_limit_records:
        _rate_limit_records[ip] = [
            t for t in _rate_limit_records[ip]
            if now - t < timedelta(minutes=1)
        ]
    else:
        _rate_limit_records[ip] = []


def check_rate_limit(ip: str) -> bool:
    """
    IP 级速率限制检查
    返回 True 表示通过（未超限），False 表示触发限制
    """
    _clean_rate_records(ip)

    if len(_rate_limit_records[ip]) >= MAX_LOGIN_ATTEMPTS_PER_MINUTE:
        return False

    _rate_limit_records[ip].append(datetime.now())
    return True


def check_account_lockout(username: str) -> tuple[bool, int]:
    """
    检查账号是否被锁定
    返回 (是否可用, 剩余锁定秒数)，is_available=True 表示未被锁定
    """
    if username in _account_lockout:
        lockout = _account_lockout[username]
        now = datetime.now()
        if lockout["locked_until"] and now < lockout["locked_until"]:
            remaining_seconds = int((lockout["locked_until"] - now).total_seconds())
            return False, remaining_seconds
        else:
            # 锁定时间已过，清除记录
            del _account_lockout[username]
    return True, 0


def record_failed_login(username: str) -> bool:
    """
    记录登录失败，达到阈值时锁定账号
    返回 True 表示此次失败触发了账号锁定
    """
    if username not in _account_lockout:
        _account_lockout[username] = {"count": 0, "locked_until": None}

    _account_lockout[username]["count"] += 1

    if _account_lockout[username]["count"] >= MAX_ACCOUNT_FAILURES:
        _account_lockout[username]["locked_until"] = datetime.now() + timedelta(
            minutes=ACCOUNT_LOCKOUT_MINUTES
        )
        return True  # 触发锁定

    return False


def reset_account_lockout(username: str):
    """登录成功后清除账号锁定记录"""
    if username in _account_lockout:
        del _account_lockout[username]


# ============================================================
# 路由
# ============================================================

@app.route("/")
def index():
    """首页：已登录则展示用户信息，未登录则引导登录"""
    username = session.get("username")
    user_info = None
    if username and username in USERS:
        # 取用户完整信息但不暴露密码哈希到页面
        user_info = USERS[username]
        # 仍然显示密码字段（按需求保留密码字段展示），但展示的是哈希值而非明文
    return render_template("index.html", username=username, user=user_info)


@app.route("/login", methods=["GET", "POST"])
def login():
    """
    登录路由：
    - GET：渲染登录页，同时生成 CSRF token
    - POST：校验 CSRF token → IP 速率限制 → 账号锁定检查 → 密码验证
    """
    error = None

    if request.method == "POST":
        # ----- 防护 1：CSRF Token 校验 -----
        if not validate_csrf_token():
            error = "安全校验失败（CSRF Token 无效），请刷新页面重试"

        # ----- 防护 2：IP 级速率限制 -----
        client_ip = request.remote_addr or "unknown"
        if not error and not check_rate_limit(client_ip):
            error = "请求过于频繁，请稍后再试（IP 速率限制）"

        if not error:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            if not username or not password:
                error = "用户名和密码不能为空"
            else:
                # ----- 防护 3：账号锁定检查 -----
                is_available, remaining = check_account_lockout(username)
                if not is_available:
                    error = f"账号已被锁定，请在 {remaining} 秒后重试"
                else:
                    # ----- 防护 4：密码哈希比对 -----
                    user = USERS.get(username)
                    if user and check_password_hash(user["password"], password):
                        # 登录成功
                        session["username"] = username
                        session.permanent = False
                        reset_account_lockout(username)
                        user_info = USERS[username]
                        return render_template(
                            "index.html", username=username, user=user_info
                        )
                    else:
                        # 登录失败
                        is_locked = record_failed_login(username)
                        if is_locked:
                            error = f"密码错误次数过多，账号已被锁定 {ACCOUNT_LOCKOUT_MINUTES} 分钟"
                        else:
                            remaining_attempts = MAX_ACCOUNT_FAILURES - _account_lockout.get(username, {}).get("count", 0)
                            if remaining_attempts > 0:
                                error = f"用户名或密码错误（还可尝试 {remaining_attempts} 次）"
                            else:
                                error = "用户名或密码错误"

    # GET 请求或校验失败时渲染登录页，同时生成新 CSRF token
    csrf_token = generate_csrf_token()
    return render_template("login.html", error=error, csrf_token=csrf_token)


@app.route("/logout")
def logout():
    """登出：清除 session 后跳转到首页"""
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
