
import os
import sqlite3
import secrets
import logging
import io
import uuid
import requests
import boto3
from botocore.config import Config
from werkzeug.utils import secure_filename
from flask import send_file
from datetime import date
from functools import wraps

from flask import (
    Flask, request, redirect, url_for, session,
    flash, g, render_template_string, abort
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# نمایش گزارش تک‌تک درخواست‌ها در کنسول غیرفعال می‌شود.
logging.getLogger("werkzeug").setLevel(logging.ERROR)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
# اگر متغیرهای D1 تنظیم شوند، اطلاعات در Cloudflare D1 ذخیره می‌شود.
# در اجرای محلی، در صورت نبود تنظیمات D1 از SQLite استفاده می‌شود.
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "school_test.db")
USE_D1 = all(os.environ.get(k) for k in ("D1_WORKER_URL", "D1_WORKER_SECRET"))
MAX_CONTENT_LENGTH = 100 * 1024 * 1024  # حداکثر ۱۰۰ مگابایت برای هر درخواست
ALLOWED_MIME_TYPES = {
    "image/jpeg", "image/png", "image/webp", "image/gif",
    "video/mp4", "video/webm", "video/quicktime",
    "audio/mpeg", "audio/mp4", "audio/aac", "audio/wav",
    "audio/ogg", "audio/webm"
}
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH

ROLES = {
    "admin": "مدیر",
    "teacher": "معلم",
    "supervisor": "ناظم",
    "student": "دانش‌آموز",
    "parent": "والدین"
}

# ---------------- پایگاه داده ----------------

class D1Row(dict):
    """ردیفی با دسترسی هم به نام ستون و هم به شماره ستون، شبیه sqlite3.Row."""
    def __init__(self, data):
        super().__init__(data)
        self._keys = list(data.keys())
    def __getitem__(self, key):
        if isinstance(key, int):
            key = self._keys[key]
        return super().__getitem__(key)


class D1Cursor:
    def __init__(self, rows=None, meta=None):
        self.rows = [D1Row(x) for x in (rows or [])]
        meta = meta or {}
        self.lastrowid = meta.get("last_row_id")
        self.rowcount = meta.get("changes", 0)
    def fetchone(self):
        return self.rows.pop(0) if self.rows else None
    def fetchall(self):
        rows, self.rows = self.rows, []
        return rows


class D1Connection:
    def __init__(self):
        self.url = os.environ["D1_WORKER_URL"].rstrip("/") + "/query"
        self.token = os.environ["D1_WORKER_SECRET"]
        self.http = requests.Session()
    def execute(self, sql, params=()):
        # این دستورها مخصوص SQLite محلی هستند و در D1 لازم نیستند.
        command = sql.strip().upper()
        if command.startswith("PRAGMA") or command.startswith("BEGIN"):
            return D1Cursor()
        response = self.http.post(
            self.url,
            headers={"X-App-Secret": self.token,
                     "Content-Type": "application/json"},
            json={"sql": sql, "params": list(params or [])}, timeout=30
        )
        response.raise_for_status()
        payload = response.json()
        if not payload.get("success"):
            raise RuntimeError(str(payload.get("errors") or "خطای Cloudflare D1"))
        result = (payload.get("result") or [{}])[0]
        if not result.get("success", True):
            raise RuntimeError(str(result.get("error") or "خطای اجرای پرس‌وجوی D1"))
        return D1Cursor(result.get("results") or [], result.get("meta") or {})
    def executescript(self, script):
        for statement in script.split(";"):
            if statement.strip():
                self.execute(statement)
    def commit(self):
        # هر دستور D1 از طریق API مستقل ثبت می‌شود.
        return None
    def rollback(self):
        return None
    def close(self):
        self.http.close()


def db():
    if "db" not in g:
        if USE_D1:
            g.db = D1Connection()
        else:
            g.db = sqlite3.connect(DB_PATH)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    conn = D1Connection() if USE_D1 else sqlite3.connect(DB_PATH)
    if not USE_D1:
        conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        full_name TEXT NOT NULL,
        role TEXT NOT NULL,
        student_id INTEGER REFERENCES users(id),
        phone TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS teacher_codes(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT UNIQUE NOT NULL,
        used INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS grades(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id INTEGER NOT NULL REFERENCES users(id),
        teacher_id INTEGER NOT NULL REFERENCES users(id),
        subject TEXT NOT NULL,
        score REAL NOT NULL,
        note TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS attendance(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id INTEGER NOT NULL REFERENCES users(id),
        teacher_id INTEGER NOT NULL REFERENCES users(id),
        day TEXT NOT NULL,
        status TEXT NOT NULL,
        note TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS news(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        author_id INTEGER NOT NULL REFERENCES users(id),
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS uploads(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id INTEGER NOT NULL REFERENCES users(id),
        filename TEXT NOT NULL,
        object_key TEXT UNIQUE NOT NULL,
        content_type TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_grades_student ON grades(student_id);
    CREATE INDEX IF NOT EXISTS idx_attendance_student ON attendance(student_id);
    CREATE INDEX IF NOT EXISTS idx_uploads_owner ON uploads(owner_id);
    """)
    # ارتقای امن جدول قدیمی users برای افزودن شماره تماس
    try:
        conn.execute("ALTER TABLE users ADD COLUMN phone TEXT DEFAULT ''")
    except Exception:
        pass  # ستون از قبل وجود دارد.
    conn.commit()
    conn.close()


# ---------------- امنیت و ورود ----------------

def get_user():
    uid = session.get("uid")
    if not uid:
        return None
    return db().execute(
        "SELECT * FROM users WHERE id=?", (uid,)
    ).fetchone()


@app.before_request
def csrf_protection():
    if request.method == "POST":
        token = session.get("csrf")
        submitted = request.form.get("csrf", "")
        if not token or not secrets.compare_digest(token, submitted):
            abort(400, "درخواست نامعتبر است. صفحه را تازه‌سازی کنید.")


@app.context_processor
def inject_globals():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)
    return {
        "csrf": session["csrf"],
        "user": get_user(),
        "roles": ROLES,
        "today": date.today().isoformat()
    }


def login_required(*allowed):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            user = get_user()
            if not user:
                return redirect(url_for("login"))
            if allowed and user["role"] not in allowed:
                abort(403)
            return func(*args, **kwargs)
        return wrapper
    return decorator


# ---------------- قالب مشترک ----------------

BASE = """
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#123c2c">
<title>{{ title }} | مدرسه هوشمند</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;600;700;800&display=swap');
:root{
--green:#174d37;--green2:#28754e;--gold:#dfb947;
--bg:#f2f6f2;--text:#203329;--muted:#758279;
--border:#e2eae3;--white:#fff
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font-family:Vazirmatn,Tahoma,sans-serif}
header{
background:linear-gradient(120deg,#103a29,#28754e);
color:white;padding:17px 5%;display:flex;justify-content:space-between;
align-items:center;gap:15px;flex-wrap:wrap;box-shadow:0 5px 20px #0001
}
.brand{font-size:19px;font-weight:800}
.brand small{display:block;font-size:11px;color:#d5e9d9;font-weight:400}
nav{display:flex;gap:14px;flex-wrap:wrap}
nav a{color:white;text-decoration:none;font-size:13px}
.container{width:min(1120px,93%);margin:28px auto;min-height:65vh}
.hero{background:linear-gradient(120deg,#174d37,#287a50);
color:white;padding:27px;border-radius:20px;margin-bottom:20px}
.hero h1{margin:0 0 8px;font-size:24px}
.hero p{margin:0;color:#e3eee5}
.card{background:white;border:1px solid var(--border);
border-radius:17px;padding:21px;margin-bottom:17px;
box-shadow:0 7px 25px #173c2910}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:15px}
.stat{background:#f7faf7;border:1px solid var(--border);
border-radius:14px;padding:17px}
.stat strong{display:block;font-size:25px;color:var(--green)}
.stat span{font-size:13px;color:var(--muted)}
h2{font-size:19px;margin-top:0}
input,select,textarea{
width:100%;padding:12px;border:1px solid #dce5dc;
border-radius:10px;font:inherit;margin:6px 0 13px;background:white
}
textarea{min-height:90px}
label{font-size:13px;font-weight:600}
button,.btn{background:var(--green2);color:white;border:0;
border-radius:10px;padding:11px 17px;font:inherit;font-size:13px;
cursor:pointer;text-decoration:none;display:inline-block}
button:hover,.btn:hover{background:var(--green)}
.gold{background:#a77c18}
.gray{background:#65746b}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:right;padding:11px;border-bottom:1px solid var(--border)}
th{background:#f4f8f4}
.muted{font-size:13px;color:var(--muted)}
.flash{background:#e9f5eb;padding:12px;border-radius:10px;margin-bottom:12px}
footer{text-align:center;color:var(--muted);font-size:12px;padding:25px}
@media(max-width:600px){
header{padding:15px 4%}.container{width:95%;margin:17px auto}
.card{padding:15px}.hero h1{font-size:20px}
table{font-size:11px}th,td{padding:8px}
}
</style>
</head>
<body>
<header>
<div class="brand">🏫 مدرسه هوشمند
<small>سامانه یکپارچه مدیریت آموزشی</small></div>
<nav>
{% if user %}
<a href="{{ url_for('dashboard') }}">داشبورد</a>
    <a href="{{ url_for('media_page') }}">رسانه‌ها</a>
<a href="{{ url_for('change_password') }}">تغییر رمز</a>
<a href="{{ url_for('logout') }}">خروج</a>
{% else %}
<a href="{{ url_for('login') }}">ورود</a>
<a href="{{ url_for('teacher_register') }}">ثبت‌نام معلم</a>
{% endif %}
</nav>
</header>
<main class="container">
{% for message in get_flashed_messages() %}
<div class="flash">{{ message }}</div>
{% endfor %}
{{ content|safe }}
</main>
<footer>سامانه مدیریت مدرسه هوشمند | طراح: محمد مهدی عباسی</footer>
</body>
</html>
"""


def render(title, template, **kwargs):
    content = render_template_string(template, **kwargs)
    return render_template_string(BASE, title=title, content=content)


# ---------------- صفحه اصلی و ورود ----------------

@app.route("/favicon.ico")
def favicon():
    # جلوگیری از خطای 404 آیکون مرورگر
    return "", 204


@app.route("/")
def home():
    return redirect(url_for("dashboard") if get_user()
                    else url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    # اگر هنوز هیچ حسابی وجود ندارد، اولین بازدیدکننده را به ساخت مدیر هدایت کن.
    user_count = db().execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if user_count == 0:
        return redirect(url_for("setup"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        u = db().execute(
            "SELECT * FROM users WHERE username=?", (username,)
        ).fetchone()

        if u and check_password_hash(u["password"], password):
            session.clear()
            session["uid"] = u["id"]
            session["csrf"] = secrets.token_hex(32)
            return redirect(url_for("dashboard"))
        # پیام خطای ورود نمایش داده نمی‌شود.

    return render("ورود", """
    <div class="card" style="max-width:460px;margin:35px auto">
    <h2>ورود به سامانه مدرسه</h2>
    <form method="post">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>نام کاربری</label>
    <input name="username" required autocomplete="username">
    <label>رمز عبور</label>
    <input name="password" type="password" required autocomplete="current-password">
    <button style="width:100%">ورود</button>
    </form>
    <p class="muted">ثبت‌نام معلم با کد یک‌بارمصرف مدیر انجام می‌شود.</p>
    <a class="btn gray" href="{{ url_for('teacher_register') }}">ثبت‌نام معلم</a>
    </div>
    """)


@app.route("/setup", methods=["GET", "POST"])
def setup():
    conn = db()
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] != 0:
        return render("راه‌اندازی بسته است", """
        <div class="card"><h2>راه‌اندازی اولیه قبلاً انجام شده است.</h2>
        <p>ساخت حساب مدیر جدید از این صفحه امکان‌پذیر نیست.</p>
        <a class="btn" href="{{ url_for('login') }}">رفتن به صفحه ورود</a></div>
        """), 403

    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not name or not username or len(password) < 10:
            flash("نام و نام کاربری را وارد کن؛ رمز باید حداقل ۱۰ نویسه باشد.")
        elif password != confirm:
            flash("تکرار رمز عبور با رمز اصلی یکسان نیست.")
        else:
            try:
                # قفل نوشتن مانع مدیر شدن هم‌زمان دو ثبت‌نام‌کننده می‌شود.
                conn.execute("BEGIN IMMEDIATE")
                count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                if count != 0:
                    conn.rollback()
                    return render("راه‌اندازی بسته است", """
                    <div class="card"><h2>حساب مدیر قبلاً ساخته شده است.</h2>
                    <a class="btn" href="{{ url_for('login') }}">ورود</a></div>
                    """), 403
                cur = conn.execute(
                    "INSERT INTO users(username,password,full_name,role) VALUES(?,?,?,'admin')",
                    (username, generate_password_hash(password), name)
                )
                conn.commit()
                session.clear()
                session["uid"] = conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]
                session["csrf"] = secrets.token_hex(32)
                flash("حساب مدیر با موفقیت ساخته شد.")
                return redirect(url_for("dashboard"))
            except sqlite3.IntegrityError:
                conn.rollback()
                flash("این نام کاربری قبلاً ثبت شده است.")
            except Exception:
                conn.rollback()
                raise

    return render("راه‌اندازی اولیه", """
    <div class="card" style="max-width:500px;margin:25px auto">
    <h2>ساخت اولین حساب مدیر</h2>
    <p class="muted">این فرم فقط تا قبل از ساخته‌شدن اولین حساب فعال است. پس از ثبت، برای همیشه بسته می‌شود.</p>
    <form method="post">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>نام و نام خانوادگی</label><input name="full_name" required maxlength="120">
    <label>نام کاربری مدیر</label><input name="username" required maxlength="80" autocomplete="username">
    <label>رمز عبور (حداقل ۱۰ نویسه)</label><input name="password" type="password" minlength="10" required autocomplete="new-password">
    <label>تکرار رمز عبور</label><input name="confirm_password" type="password" minlength="10" required autocomplete="new-password">
    <button style="width:100%">ساخت حساب مدیر و ورود</button>
    </form></div>
    """)


@app.route("/logout")
@login_required()
def logout():
    session.clear()
    flash("با موفقیت خارج شدی.")
    return redirect(url_for("login"))


@app.route("/change-password", methods=["GET", "POST"])
@login_required()
def change_password():
    if request.method == "POST":
        old = request.form.get("old_password", "")
        new = request.form.get("new_password", "")
        u = get_user()
        if not check_password_hash(u["password"], old):
            flash("رمز فعلی اشتباه است.")
        elif len(new) < 10:
            flash("رمز جدید باید حداقل ۱۰ نویسه داشته باشد.")
        else:
            db().execute(
                "UPDATE users SET password=? WHERE id=?",
                (generate_password_hash(new), u["id"])
            )
            db().commit()
            flash("رمز عبور تغییر کرد.")
            return redirect(url_for("dashboard"))

    return render("تغییر رمز", """
    <div class="card">
    <h2>تغییر رمز عبور</h2>
    <form method="post">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>رمز فعلی</label><input type="password" name="old_password" required>
    <label>رمز جدید (حداقل ۱۰ نویسه)</label><input type="password" name="new_password" minlength="10" required>
    <button>تغییر رمز</button>
    </form></div>
    """)


# ---------------- پنل مدیریت کاربران ----------------

@app.route("/users", methods=["GET", "POST"])
@login_required("admin")
def users():
    conn = db()
    students = conn.execute(
        "SELECT id,full_name FROM users WHERE role='student' ORDER BY full_name"
    ).fetchall()

    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        phone = request.form.get("phone", "").strip()[:30]
        linked = request.form.get("student_id", "").strip()

        if not name or not username or len(password) < 10 or role not in ROLES:
            flash("اطلاعات نامعتبر است؛ رمز باید حداقل ۱۰ نویسه باشد.")
        else:
            student_id = None
            if role == "parent" and linked:
                s = conn.execute(
                    "SELECT id FROM users WHERE id=? AND role='student'",
                    (linked,)
                ).fetchone()
                if not s:
                    flash("دانش‌آموز انتخاب‌شده معتبر نیست.")
                    return redirect(url_for("users"))
                student_id = s["id"]

            try:
                conn.execute(
                    """INSERT INTO users(username,password,full_name,role,student_id,phone)
                    VALUES(?,?,?,?,?,?)""",
                    (username, generate_password_hash(password),
                     name, role, student_id, phone)
                )
                conn.commit()
                flash("حساب کاربری ساخته شد.")
            except sqlite3.IntegrityError:
                flash("این نام کاربری قبلاً ثبت شده است.")

        return redirect(url_for("users"))

    all_users = conn.execute(
        """SELECT u.*,s.full_name AS student_name
        FROM users u LEFT JOIN users s ON u.student_id=s.id
        ORDER BY u.id DESC"""
    ).fetchall()

    return render("مدیریت کاربران", """
    <div class="hero"><h1>مدیریت کاربران</h1>
    <p>ساخت حساب برای اعضای مدرسه</p></div>
    <div class="card">
    <h2>ایجاد حساب جدید</h2>
    <form method="post">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>نام کامل</label><input name="full_name" required>
    <label>نام کاربری</label><input name="username" required>
    <label>شماره تماس (اختیاری)</label><input name="phone" type="tel" maxlength="30">
    <label>رمز اولیه (حداقل ۱۰ نویسه)</label>
    <input name="password" type="password" minlength="10" required>
    <label>نقش</label>
    <select name="role">
    {% for key,label in roles.items() %}<option value="{{ key }}">{{ label }}</option>{% endfor %}
    </select>
    <label>دانش‌آموز مرتبط با حساب والدین</label>
    <select name="student_id"><option value="">بدون اتصال</option>
    {% for s in students %}<option value="{{ s.id }}">{{ s.full_name }} - شناسه {{ s.id }}</option>{% endfor %}
    </select>
    <button>ایجاد حساب</button>
    </form></div>
    <div class="card"><h2>فهرست کاربران</h2>
    <table><tr><th>شناسه</th><th>نام</th><th>نام کاربری</th><th>نقش</th><th>دانش‌آموز مرتبط</th></tr>
    {% for u in all_users %}
    <tr><td>{{ u.id }}</td><td>{{ u.full_name }}</td>
    <td>{{ u.username }}</td><td>{{ roles[u.role] }}</td>
    <td>{{ u.student_name or '—' }}</td></tr>
    {% endfor %}</table></div>
    """, students=students, all_users=all_users)


# ---------------- کد ثبت‌نام معلم ----------------

@app.route("/codes", methods=["GET", "POST"])
@login_required("admin")
def codes():
    conn = db()
    if request.method == "POST":
        code = secrets.token_urlsafe(12)
        conn.execute("INSERT INTO teacher_codes(code) VALUES(?)", (code,))
        conn.commit()
        flash("کد جدید: " + code)

    items = conn.execute(
        "SELECT * FROM teacher_codes ORDER BY id DESC"
    ).fetchall()

    return render("کدهای معلم", """
    <div class="card"><h2>ساخت کد یک‌بارمصرف</h2>
    <form method="post"><input type="hidden" name="csrf" value="{{ csrf }}">
    <button>ساخت کد</button></form></div>
    <div class="card"><h2>کدهای ثبت‌نام</h2>
    <table><tr><th>کد</th><th>وضعیت</th><th>تاریخ</th></tr>
    {% for c in items %}<tr><td dir="ltr">{{ c.code }}</td>
    <td>{{ 'استفاده شده' if c.used else 'استفاده نشده' }}</td>
    <td>{{ c.created_at }}</td></tr>{% endfor %}
    </table></div>
    """, items=items)


@app.route("/teacher-register", methods=["GET", "POST"])
def teacher_register():
    conn = db()
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        code = request.form.get("code", "").strip()
        phone = request.form.get("phone", "").strip()[:30]

        c = conn.execute(
            "SELECT * FROM teacher_codes WHERE code=? AND used=0",
            (code,)
        ).fetchone()

        if not c:
            flash("کد نامعتبر یا استفاده‌شده است.")
        elif not name or not username or len(password) < 10:
            flash("اطلاعات کامل نیست یا رمز کمتر از ۱۰ نویسه است.")
        else:
            try:
                conn.execute(
                    """INSERT INTO users(username,password,full_name,role,phone)
                    VALUES(?,?,?,'teacher',?)""",
                    (username, generate_password_hash(password), name, phone)
                )
                conn.execute(
                    "UPDATE teacher_codes SET used=1 WHERE id=?",
                    (c["id"],)
                )
                conn.commit()
                flash("ثبت‌نام انجام شد؛ اکنون وارد شو.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("این نام کاربری قبلاً انتخاب شده است.")

    return render("ثبت‌نام معلم", """
    <div class="card" style="max-width:480px;margin:auto">
    <h2>ثبت‌نام معلم</h2>
    <form method="post">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>نام کامل</label><input name="full_name" required>
    <label>نام کاربری</label><input name="username" required>
    <label>شماره تماس (اختیاری)</label><input name="phone" type="tel" maxlength="30">
    <label>رمز عبور (حداقل ۱۰ نویسه)</label>
    <input name="password" type="password" minlength="10" required>
    <label>کد مدیر</label><input name="code" required>
    <button>ثبت‌نام</button>
    </form></div>
    """)


# ---------------- نمرات و حضور و غیاب ----------------

@app.route("/grade/add", methods=["POST"])
@login_required("admin", "teacher")
def add_grade():
    try:
        sid = int(request.form.get("student_id", ""))
        score = float(request.form.get("score", ""))
    except ValueError:
        flash("شناسه یا نمره نامعتبر است.")
        return redirect(url_for("dashboard"))

    subject = request.form.get("subject", "").strip()
    note = request.form.get("note", "").strip()
    student = db().execute(
        "SELECT id FROM users WHERE id=? AND role='student'", (sid,)
    ).fetchone()

    if not student or not subject or not 0 <= score <= 20:
        flash("اطلاعات نمره معتبر نیست.")
    else:
        db().execute(
            """INSERT INTO grades(student_id,teacher_id,subject,score,note)
            VALUES(?,?,?,?,?)""",
            (sid, get_user()["id"], subject, score, note)
        )
        db().commit()
        flash("نمره ثبت شد.")
    return redirect(url_for("dashboard"))


@app.route("/attendance/add", methods=["POST"])
@login_required("admin", "teacher", "supervisor")
def add_attendance():
    try:
        sid = int(request.form.get("student_id", ""))
        day = date.fromisoformat(request.form.get("day", ""))
    except ValueError:
        flash("شناسه یا تاریخ نامعتبر است.")
        return redirect(url_for("dashboard"))

    status = request.form.get("status", "")
    note = request.form.get("note", "").strip()
    allowed = ["حاضر", "غایب", "تأخیر", "غیبت موجه", "غیبت غیرموجه"]

    student = db().execute(
        "SELECT id FROM users WHERE id=? AND role='student'", (sid,)
    ).fetchone()

    if not student or status not in allowed:
        flash("اطلاعات حضور و غیاب معتبر نیست.")
    else:
        db().execute(
            """INSERT INTO attendance(student_id,teacher_id,day,status,note)
            VALUES(?,?,?,?,?)""",
            (sid, get_user()["id"], day.isoformat(), status, note)
        )
        db().commit()
        flash("حضور و غیاب ثبت شد.")
    return redirect(url_for("dashboard"))


# ---------------- کارنامه ----------------

def report(student_id):
    conn = db()
    student = conn.execute(
        "SELECT * FROM users WHERE id=? AND role='student'", (student_id,)
    ).fetchone()
    if not student:
        abort(404)

    grades = conn.execute(
        """SELECT g.*,u.full_name AS teacher
        FROM grades g JOIN users u ON u.id=g.teacher_id
        WHERE g.student_id=? ORDER BY g.id DESC""", (student_id,)
    ).fetchall()

    attendance = conn.execute(
        """SELECT * FROM attendance WHERE student_id=?
        ORDER BY day DESC,id DESC""", (student_id,)
    ).fetchall()

    average = round(sum(x["score"] for x in grades) / len(grades), 2) if grades else None
    level = (
        "الماس" if average is not None and average >= 19 else
        "طلایی" if average is not None and average >= 17 else
        "نقره‌ای" if average is not None and average >= 14 else
        "برنزی" if average is not None else "تعیین نشده"
    )

    return render("کارنامه", """
    <div class="hero"><h1>کارنامه دانش‌آموز</h1>
    <p>{{ student.full_name }}</p></div>
    <div class="grid">
    <div class="stat"><strong>{{ average if average is not none else '—' }}</strong><span>میانگین</span></div>
    <div class="stat"><strong>{{ level }}</strong><span>سطح آموزشی</span></div>
    <div class="stat"><strong>{{ grades|length }}</strong><span>تعداد نمرات</span></div>
    </div>
    <div class="card"><h2>نمرات</h2>
    <table><tr><th>درس</th><th>نمره</th><th>توضیحات</th><th>تاریخ</th></tr>
    {% for x in grades %}<tr><td>{{ x.subject }}</td><td>{{ x.score }}</td>
    <td>{{ x.note or '—' }}</td><td>{{ x.created_at }}</td></tr>
    {% else %}<tr><td colspan="4">نمره‌ای ثبت نشده است.</td></tr>{% endfor %}
    </table></div>
    <div class="card"><h2>حضور و غیاب</h2>
    <table><tr><th>تاریخ</th><th>وضعیت</th><th>توضیحات</th></tr>
    {% for x in attendance %}<tr><td>{{ x.day }}</td><td>{{ x.status }}</td>
    <td>{{ x.note or '—' }}</td></tr>
    {% else %}<tr><td colspan="3">موردی ثبت نشده است.</td></tr>{% endfor %}
    </table></div>
    """, student=student, grades=grades, attendance=attendance,
    average=average, level=level)


@app.route("/report/<int:student_id>")
@login_required("admin", "teacher", "supervisor", "parent")
def student_report(student_id):
    u = get_user()
    if u["role"] == "parent" and u["student_id"] != student_id:
        abort(403)
    return report(student_id)


@app.route("/my-report")
@login_required("student")
def my_report():
    return report(get_user()["id"])


# ---------------- اخبار ----------------

def news_html():
    items = db().execute(
        """SELECT n.*,u.full_name FROM news n
        JOIN users u ON u.id=n.author_id ORDER BY n.id DESC LIMIT 30"""
    ).fetchall()
    return render_template_string("""
    <div class="card"><h2>اخبار و اطلاعیه‌های مدرسه</h2>
    {% for n in items %}
    <article style="border-bottom:1px solid #eee;padding:12px 0">
    <h3>{{ n.title }}</h3><p>{{ n.body }}</p>
    <small class="muted">{{ n.full_name }} | {{ n.created_at }}</small>
    </article>
    {% else %}<p>هنوز خبری منتشر نشده است.</p>{% endfor %}
    </div>
    """, items=items)


@app.route("/news", methods=["GET", "POST"])
@login_required("admin")
def news_page():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        body = request.form.get("body", "").strip()
        if title and body:
            db().execute(
                "INSERT INTO news(author_id,title,body) VALUES(?,?,?)",
                (get_user()["id"], title, body)
            )
            db().commit()
            flash("خبر منتشر شد.")
        else:
            flash("عنوان و متن خبر را وارد کن.")
        return redirect(url_for("news_page"))

    return render("اخبار", """
    <div class="card"><h2>انتشار خبر</h2>
    <form method="post">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>عنوان</label><input name="title" required>
    <label>متن خبر</label><textarea name="body" required></textarea>
    <button>انتشار</button>
    </form></div>
    {{ news|safe }}
    """, news=news_html())


# ---------------- بارگذاری و نمایش فایل‌ها در Cloudflare R2 ----------------
def r2_client():
    required = ["R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_BUCKET"]
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        raise RuntimeError("تنظیمات فضای فایل کامل نیست: " + ", ".join(missing))
    return boto3.client(
        "s3",
        endpoint_url="https://" + os.environ["R2_ACCOUNT_ID"] + ".r2.cloudflarestorage.com",
        aws_access_key_id=os.environ["R2_ACCESS_KEY_ID"],
        aws_secret_access_key=os.environ["R2_SECRET_ACCESS_KEY"],
        region_name="auto", config=Config(signature_version="s3v4")
    )


@app.route("/media", methods=["GET", "POST"])
@login_required()
def media_page():
    if request.method == "POST":
        if get_user()["role"] not in ("admin", "teacher", "supervisor"):
            abort(403)
        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            flash("ابتدا یک فایل انتخاب کن.")
            return redirect(url_for("media_page"))
        content_type = (uploaded.mimetype or "").lower()
        if content_type not in ALLOWED_MIME_TYPES:
            flash("فقط عکس، ویدیو و فایل صوتی با فرمت‌های مجاز قابل بارگذاری است.")
            return redirect(url_for("media_page"))
        filename = secure_filename(uploaded.filename)[:150] or "media-file"
        object_key = "school-media/" + uuid.uuid4().hex
        try:
            storage = r2_client()
            storage.upload_fileobj(
                uploaded, os.environ["R2_BUCKET"], object_key,
                ExtraArgs={"ContentType": content_type}
            )
            db().execute(
                "INSERT INTO uploads(owner_id,filename,object_key,content_type) VALUES(?,?,?,?)",
                (get_user()["id"], filename, object_key, content_type)
            )
            db().commit()
            flash("فایل با موفقیت بارگذاری شد.")
        except Exception:
            app.logger.exception("Media upload failed")
            flash("بارگذاری انجام نشد. تنظیمات R2 را در Render بررسی کن.")
        return redirect(url_for("media_page"))

    items = db().execute(
        """SELECT uploads.*,users.full_name AS owner_name
        FROM uploads JOIN users ON users.id=uploads.owner_id
        ORDER BY uploads.id DESC LIMIT 100"""
    ).fetchall()
    return render("رسانه‌های مدرسه", """
    <div class="hero"><h1>رسانه‌های مدرسه</h1>
    <p>عکس، ویدیو و فایل صوتی</p></div>
    {% if user.role in ['admin','teacher','supervisor'] %}
    <div class="card"><h2>بارگذاری فایل جدید</h2>
    <form method="post" enctype="multipart/form-data">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>انتخاب عکس، ویدیو یا ویس (حداکثر ۱۰۰ مگابایت)</label>
    <input type="file" name="file" accept="image/*,video/mp4,video/webm,video/quicktime,audio/*" required>
    <button>بارگذاری</button></form></div>
    {% endif %}
    <div class="card"><h2>فایل‌های بارگذاری‌شده</h2>
    {% for item in items %}
      <article style="padding:12px 0;border-bottom:1px solid #eee">
      <strong>{{ item.filename }}</strong>
      <p class="muted">بارگذار: {{ item.owner_name }} | {{ item.created_at }}</p>
      {% if item.content_type.startswith('image/') %}
        <img src="{{ url_for('media_file', file_id=item.id) }}" alt="{{ item.filename }}" style="max-width:100%;max-height:360px;border-radius:12px">
      {% elif item.content_type.startswith('video/') %}
        <video controls preload="metadata" style="width:100%;max-height:360px"><source src="{{ url_for('media_file', file_id=item.id) }}" type="{{ item.content_type }}"></video>
      {% elif item.content_type.startswith('audio/') %}
        <audio controls preload="none" style="width:100%"><source src="{{ url_for('media_file', file_id=item.id) }}" type="{{ item.content_type }}"></audio>
      {% endif %}</article>
    {% else %}<p>هنوز فایلی بارگذاری نشده است.</p>{% endfor %}
    </div>
    """, items=items)


@app.route("/media/file/<int:file_id>")
@login_required()
def media_file(file_id):
    item = db().execute("SELECT * FROM uploads WHERE id=?", (file_id,)).fetchone()
    if not item:
        abort(404)
    try:
        obj = r2_client().get_object(Bucket=os.environ["R2_BUCKET"], Key=item["object_key"])
        data = obj["Body"].read()
        return send_file(io.BytesIO(data), mimetype=item["content_type"],
                         download_name=item["filename"], as_attachment=False,
                         max_age=0)
    except Exception:
        app.logger.exception("Media download failed")
        abort(404)


# ---------------- داشبورد ----------------

@app.route("/dashboard")
@login_required()
def dashboard():
    u = get_user()
    conn = db()

    if u["role"] == "admin":
        counts = {
            ROLES[r]: conn.execute(
                "SELECT COUNT(*) FROM users WHERE role=?", (r,)
            ).fetchone()[0]
            for r in ROLES
        }
        return render("پنل مدیریت", """
        <div class="hero"><h1>پنل مدیریت مدرسه</h1>
        <p>خوش آمدی، {{ u.full_name }}</p></div>
        <div class="grid">
        {% for k,v in counts.items() %}
        <div class="stat"><strong>{{ v }}</strong><span>{{ k }}</span></div>
        {% endfor %}
        </div>
        <div class="grid" style="margin-top:18px">
        <div class="card"><h2>مدیریت کاربران</h2>
        <a class="btn" href="{{ url_for('users') }}">ورود</a></div>
        <div class="card"><h2>کدهای معلم</h2>
        <a class="btn gold" href="{{ url_for('codes') }}">ورود</a></div>
        <div class="card"><h2>اخبار</h2>
        <a class="btn" href="{{ url_for('news_page') }}">ورود</a></div>
        </div>{{ news|safe }}
        """, u=u, counts=counts, news=news_html())

    if u["role"] == "student":
        return redirect(url_for("my_report"))

    if u["role"] == "parent":
        if not u["student_id"]:
            return render("پنل والدین", """
            <div class="card"><h2>هنوز دانش‌آموزی متصل نشده است.</h2>
            <p>با مدیر مدرسه تماس بگیر.</p></div>""")
        return redirect(url_for("student_report", student_id=u["student_id"]))

    students = conn.execute(
        "SELECT id,full_name,username FROM users WHERE role='student' ORDER BY full_name"
    ).fetchall()

    return render("پنل آموزشی", """
    <div class="hero"><h1>پنل {{ role_name }}</h1>
    <p>خوش آمدی، {{ u.full_name }}</p></div>
    <div class="grid">
    <div class="card"><h2>ثبت نمره</h2>
    <form method="post" action="{{ url_for('add_grade') }}">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>دانش‌آموز</label><select name="student_id" required>
    {% for s in students %}<option value="{{ s.id }}">{{ s.full_name }}</option>{% endfor %}
    </select>
    <label>درس</label><input name="subject" required>
    <label>نمره از ۲۰</label><input name="score" type="number" min="0" max="20" step="0.25" required>
    <label>توضیحات</label><textarea name="note"></textarea>
    <button>ثبت نمره</button></form></div>
    <div class="card"><h2>ثبت حضور و غیاب</h2>
    <form method="post" action="{{ url_for('add_attendance') }}">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label>دانش‌آموز</label><select name="student_id" required>
    {% for s in students %}<option value="{{ s.id }}">{{ s.full_name }}</option>{% endfor %}
    </select>
    <label>تاریخ</label><input type="date" name="day" value="{{ today }}" required>
    <label>وضعیت</label><select name="status">
    <option>حاضر</option><option>غایب</option><option>تأخیر</option>
    <option>غیبت موجه</option><option>غیبت غیرموجه</option>
    </select>
    <label>توضیحات</label><textarea name="note"></textarea>
    <button>ثبت حضور و غیاب</button></form></div>
    </div>
    <div class="card"><h2>فهرست دانش‌آموزان</h2>
    <table><tr><th>نام</th><th>نام کاربری</th><th>کارنامه</th></tr>
    {% for s in students %}
    <tr><td>{{ s.full_name }}</td><td>{{ s.username }}</td>
    <td><a href="{{ url_for('student_report',student_id=s.id) }}">مشاهده</a></td></tr>
    {% endfor %}</table></div>
    {{ news|safe }}
    """, u=u, role_name=ROLES[u["role"]], students=students, news=news_html())


# ---------------- خطاها و شروع ----------------

@app.errorhandler(403)
def forbidden(error):
    return render("دسترسی غیرمجاز",
        "<div class='card'><h2>اجازه دسترسی به این بخش را نداری.</h2></div>"), 403


@app.errorhandler(413)
def file_too_large(error):
    return render("حجم فایل زیاد است", "<div class='card'><h2>حجم فایل باید کمتر از ۱۰۰ مگابایت باشد.</h2></div>"), 413


@app.errorhandler(404)
def not_found(error):
    return render("صفحه پیدا نشد",
        "<div class='card'><h2>صفحه موردنظر پیدا نشد.</h2></div>"), 404


# ایجاد جدول‌ها هنگام بارگذاری برنامه؛ برای اجرای محلی و Gunicorn
init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=port, debug=False)
