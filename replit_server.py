"""
PyToolkit License Server — Logicore
Deploy this file on Replit as main.py
Requirements: flask, flask-cors
"""

from flask import Flask, request, jsonify, render_template_string, redirect, session
from flask_cors import CORS
import sqlite3, hashlib, uuid, datetime, os, functools

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "logicore-super-secret-2025")
CORS(app, origins="*")

ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "logicore@admin")
DB_PATH = "licenses.db"

# ══════════════════════════════════════════════
# DATABASE
# ══════════════════════════════════════════════

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS licenses (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                key         TEXT UNIQUE NOT NULL,
                client_name TEXT NOT NULL,
                plan        TEXT DEFAULT 'monthly',
                machine_id  TEXT DEFAULT NULL,
                created_at  TEXT NOT NULL,
                expires_at  TEXT NOT NULL,
                is_active   INTEGER DEFAULT 1,
                last_check  TEXT DEFAULT NULL,
                notes       TEXT DEFAULT ''
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS logs (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                key        TEXT,
                action     TEXT,
                machine_id TEXT,
                ip         TEXT,
                timestamp  TEXT
            )
        """)
        db.commit()

init_db()

# ══════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════

def generate_key(prefix="LGC"):
    raw = uuid.uuid4().hex.upper()
    return f"{prefix}-{raw[:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12:16]}"

def log_action(key, action, machine_id, ip):
    with get_db() as db:
        db.execute(
            "INSERT INTO logs (key, action, machine_id, ip, timestamp) VALUES (?,?,?,?,?)",
            (key, action, machine_id, ip, datetime.datetime.utcnow().isoformat())
        )
        db.commit()

def admin_required(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return redirect("/admin/login")
        return f(*args, **kwargs)
    return wrapper

# ══════════════════════════════════════════════
# API ENDPOINTS (used by the EXE)
# ══════════════════════════════════════════════

@app.route("/api/validate", methods=["POST"])
def validate():
    data       = request.get_json(silent=True) or {}
    key        = (data.get("key") or "").strip().upper()
    machine_id = (data.get("machine_id") or "").strip()
    ip         = request.remote_addr

    if not key or not machine_id:
        return jsonify({"valid": False, "reason": "missing_data"})

    with get_db() as db:
        row = db.execute("SELECT * FROM licenses WHERE key=?", (key,)).fetchone()

    if not row:
        log_action(key, "INVALID_KEY", machine_id, ip)
        return jsonify({"valid": False, "reason": "key_not_found"})

    if not row["is_active"]:
        log_action(key, "REVOKED", machine_id, ip)
        return jsonify({"valid": False, "reason": "key_revoked"})

    expires = datetime.datetime.fromisoformat(row["expires_at"])
    if datetime.datetime.utcnow() > expires:
        log_action(key, "EXPIRED", machine_id, ip)
        return jsonify({"valid": False, "reason": "key_expired",
                        "expired_at": row["expires_at"]})

    # Bind machine on first use
    if not row["machine_id"]:
        with get_db() as db:
            db.execute("UPDATE licenses SET machine_id=?, last_check=? WHERE key=?",
                       (machine_id, datetime.datetime.utcnow().isoformat(), key))
            db.commit()
    elif row["machine_id"] != machine_id:
        log_action(key, "MACHINE_MISMATCH", machine_id, ip)
        return jsonify({"valid": False, "reason": "machine_mismatch"})

    with get_db() as db:
        db.execute("UPDATE licenses SET last_check=? WHERE key=?",
                   (datetime.datetime.utcnow().isoformat(), key))
        db.commit()

    log_action(key, "VALID", machine_id, ip)
    return jsonify({
        "valid":       True,
        "client_name": row["client_name"],
        "plan":        row["plan"],
        "expires_at":  row["expires_at"],
        "days_left":   (expires - datetime.datetime.utcnow()).days
    })

# ══════════════════════════════════════════════
# ADMIN — HTML PANEL
# ══════════════════════════════════════════════

ADMIN_HTML = """
<!DOCTYPE html><html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Logicore — لوحة الإدارة</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;900&family=Fira+Code&display=swap');
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:#060c18;color:#e2e8f0;font-family:'Cairo',sans-serif;min-height:100vh}
  ::-webkit-scrollbar{width:6px}::-webkit-scrollbar-thumb{background:#1e3a5f;border-radius:3px}
  .topbar{background:#070d1c;border-bottom:1px solid #0f2040;padding:16px 32px;display:flex;align-items:center;justify-content:space-between}
  .logo{display:flex;align-items:center;gap:12px}
  .logo-icon{width:40px;height:40px;background:linear-gradient(135deg,#f59e0b,#d97706);border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:20px;box-shadow:0 0 20px #f59e0b44}
  .logo-text{font-size:18px;font-weight:900;color:#f59e0b}
  .logo-sub{font-size:11px;color:#475569;font-family:'Fira Code'}
  .logout{background:#1e293b;border:1px solid #334155;color:#94a3b8;padding:8px 18px;border-radius:8px;cursor:pointer;font-family:'Cairo';font-size:13px;text-decoration:none}
  .main{padding:32px}
  .stats{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:32px}
  .stat-card{background:#070d1c;border:1px solid #0f2040;border-radius:12px;padding:20px;text-align:center}
  .stat-num{font-size:32px;font-weight:900;margin-bottom:4px}
  .stat-label{font-size:12px;color:#475569}
  .section{background:#070d1c;border:1px solid #0f2040;border-radius:12px;overflow:hidden;margin-bottom:24px}
  .section-header{padding:18px 24px;border-bottom:1px solid #0f2040;display:flex;align-items:center;justify-content:space-between;background:#050c17}
  .section-title{font-size:15px;font-weight:700;color:#f1f5f9}
  .form-row{display:grid;grid-template-columns:1fr 1fr 1fr auto;gap:12px;padding:20px 24px;align-items:end}
  .form-group label{display:block;font-size:12px;color:#94a3b8;margin-bottom:6px}
  .form-group input,.form-group select{width:100%;background:#0a0f1a;border:1px solid #1e3a5f;border-radius:8px;padding:10px 14px;color:#7dd3fc;font-family:'Fira Code';font-size:13px;outline:none}
  .form-group input:focus,.form-group select:focus{border-color:#f59e0b}
  .btn{padding:10px 22px;border:none;border-radius:8px;cursor:pointer;font-family:'Cairo';font-size:13px;font-weight:700;transition:all .2s}
  .btn-gold{background:linear-gradient(135deg,#f59e0b,#d97706);color:#0a0f1a;box-shadow:0 0 16px #f59e0b44}
  .btn-red{background:#7f1d1d;border:1px solid #ef4444;color:#fca5a5}
  .btn-green{background:#064e3b;border:1px solid #10b981;color:#6ee7b7}
  .btn-blue{background:#1e3a5f;border:1px solid #3b82f6;color:#93c5fd}
  .btn:hover{transform:translateY(-1px);opacity:.9}
  table{width:100%;border-collapse:collapse}
  th{padding:12px 20px;text-align:right;font-size:12px;color:#475569;border-bottom:1px solid #0f2040;font-weight:600}
  td{padding:12px 20px;font-size:13px;border-bottom:1px solid #070d1c}
  tr:hover td{background:#050c17}
  .badge{display:inline-block;padding:3px 10px;border-radius:20px;font-size:11px;font-weight:700}
  .badge-active{background:#064e3b;color:#6ee7b7;border:1px solid #10b981}
  .badge-revoked{background:#7f1d1d;color:#fca5a5;border:1px solid #ef4444}
  .badge-expired{background:#422006;color:#fcd34d;border:1px solid #f59e0b}
  .key-code{font-family:'Fira Code';font-size:12px;color:#f59e0b;background:#0a0f1a;padding:4px 10px;border-radius:6px;border:1px solid #1e3a5f}
  .alert{padding:14px 20px;border-radius:8px;margin-bottom:20px;font-size:14px}
  .alert-success{background:#064e3b;border:1px solid #10b981;color:#6ee7b7}
  .alert-error{background:#7f1d1d;border:1px solid #ef4444;color:#fca5a5}
  .empty{text-align:center;padding:40px;color:#334155;font-size:14px}
  .logs-table td{font-size:12px;font-family:'Fira Code'}
  .action-ok{color:#10b981}.action-bad{color:#ef4444}.action-warn{color:#f59e0b}
</style>
</head>
<body>
<div class="topbar">
  <div class="logo">
    <div class="logo-icon">🔑</div>
    <div><div class="logo-text">Logicore</div><div class="logo-sub">License Manager</div></div>
  </div>
  <a href="/admin/logout" class="logout">تسجيل خروج ←</a>
</div>

<div class="main">

{% if msg %}
<div class="alert alert-{{ msg_type }}">{{ msg }}</div>
{% endif %}

<!-- Stats -->
<div class="stats">
  <div class="stat-card"><div class="stat-num" style="color:#10b981">{{ stats.active }}</div><div class="stat-label">مفاتيح نشطة</div></div>
  <div class="stat-card"><div class="stat-num" style="color:#ef4444">{{ stats.revoked }}</div><div class="stat-label">مُلغاة</div></div>
  <div class="stat-card"><div class="stat-num" style="color:#f59e0b">{{ stats.expired }}</div><div class="stat-label">منتهية الصلاحية</div></div>
  <div class="stat-card"><div class="stat-num" style="color:#7dd3fc">{{ stats.total }}</div><div class="stat-label">إجمالي المفاتيح</div></div>
</div>

<!-- Create Key -->
<div class="section">
  <div class="section-header"><span class="section-title">➕ إنشاء مفتاح جديد</span></div>
  <form method="POST" action="/admin/create">
    <div class="form-row">
      <div class="form-group"><label>اسم العميل</label><input name="client_name" placeholder="أحمد محمد" required></div>
      <div class="form-group"><label>نوع الاشتراك</label>
        <select name="plan">
          <option value="monthly">شهري (30 يوم)</option>
          <option value="quarterly">ربع سنوي (90 يوم)</option>
          <option value="yearly">سنوي (365 يوم)</option>
          <option value="lifetime">مدى الحياة (36500 يوم)</option>
        </select>
      </div>
      <div class="form-group"><label>ملاحظات</label><input name="notes" placeholder="اختياري..."></div>
      <div class="form-group"><label>&nbsp;</label><button type="submit" class="btn btn-gold">🔑 إنشاء المفتاح</button></div>
    </div>
  </form>
</div>

<!-- Keys Table -->
<div class="section">
  <div class="section-header"><span class="section-title">🗂️ جميع المفاتيح ({{ licenses|length }})</span></div>
  {% if licenses %}
  <table>
    <tr><th>المفتاح</th><th>العميل</th><th>الخطة</th><th>الحالة</th><th>الجهاز</th><th>تاريخ الانتهاء</th><th>آخر اتصال</th><th>إجراءات</th></tr>
    {% for lic in licenses %}
    <tr>
      <td><span class="key-code">{{ lic.key }}</span></td>
      <td>{{ lic.client_name }}</td>
      <td><span class="badge badge-active">{{ lic.plan }}</span></td>
      <td>
        {% if not lic.is_active %}<span class="badge badge-revoked">مُلغى</span>
        {% elif lic.expires_at < now %}<span class="badge badge-expired">منتهي</span>
        {% else %}<span class="badge badge-active">نشط</span>{% endif %}
      </td>
      <td style="font-family:'Fira Code';font-size:11px;color:#475569">{{ lic.machine_id[:16] + '...' if lic.machine_id else '—' }}</td>
      <td style="font-family:'Fira Code';font-size:11px">{{ lic.expires_at[:10] }}</td>
      <td style="font-family:'Fira Code';font-size:11px;color:#475569">{{ lic.last_check[:16].replace('T',' ') if lic.last_check else '—' }}</td>
      <td>
        <div style="display:flex;gap:6px">
          {% if lic.is_active %}
          <form method="POST" action="/admin/revoke" style="display:inline">
            <input type="hidden" name="key" value="{{ lic.key }}">
            <button type="submit" class="btn btn-red" style="padding:5px 12px;font-size:12px" onclick="return confirm('إلغاء هذا المفتاح؟')">إلغاء</button>
          </form>
          {% else %}
          <form method="POST" action="/admin/activate" style="display:inline">
            <input type="hidden" name="key" value="{{ lic.key }}">
            <button type="submit" class="btn btn-green" style="padding:5px 12px;font-size:12px">تفعيل</button>
          </form>
          {% endif %}
          <form method="POST" action="/admin/reset-machine" style="display:inline">
            <input type="hidden" name="key" value="{{ lic.key }}">
            <button type="submit" class="btn btn-blue" style="padding:5px 12px;font-size:12px" onclick="return confirm('إعادة تعيين الجهاز؟')">↺ جهاز</button>
          </form>
        </div>
      </td>
    </tr>
    {% endfor %}
  </table>
  {% else %}
  <div class="empty">لا توجد مفاتيح بعد — أنشئ أول مفتاح أعلاه</div>
  {% endif %}
</div>

<!-- Logs -->
<div class="section">
  <div class="section-header"><span class="section-title">📋 سجل الاتصالات (آخر 50)</span></div>
  {% if logs %}
  <table class="logs-table">
    <tr><th>المفتاح</th><th>الإجراء</th><th>الجهاز</th><th>IP</th><th>التوقيت</th></tr>
    {% for log in logs %}
    <tr>
      <td>{{ log.key }}</td>
      <td class="{{ 'action-ok' if log.action == 'VALID' else 'action-bad' }}">{{ log.action }}</td>
      <td style="color:#475569">{{ log.machine_id[:12] + '...' if log.machine_id else '—' }}</td>
      <td style="color:#475569">{{ log.ip }}</td>
      <td style="color:#334155">{{ log.timestamp[:16].replace('T',' ') }}</td>
    </tr>
    {% endfor %}
  </table>
  {% else %}<div class="empty">لا يوجد سجلات بعد</div>{% endif %}
</div>

</div>
</body></html>
"""

LOGIN_HTML = """
<!DOCTYPE html><html lang="ar" dir="rtl"><head>
<meta charset="UTF-8"><title>Logicore — تسجيل الدخول</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Cairo:wght@700;900&display=swap');
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:#060c18;display:flex;align-items:center;justify-content:center;min-height:100vh;font-family:'Cairo',sans-serif}
  .card{background:#070d1c;border:1px solid #0f2040;border-radius:16px;padding:40px;width:360px;text-align:center}
  .icon{width:60px;height:60px;background:linear-gradient(135deg,#f59e0b,#d97706);border-radius:14px;display:flex;align-items:center;justify-content:center;font-size:28px;margin:0 auto 20px;box-shadow:0 0 30px #f59e0b44}
  h1{color:#f59e0b;font-size:22px;margin-bottom:6px}
  p{color:#475569;font-size:13px;margin-bottom:28px}
  input{width:100%;background:#0a0f1a;border:1px solid #1e3a5f;border-radius:8px;padding:12px 16px;color:#e2e8f0;font-size:14px;outline:none;margin-bottom:14px;font-family:'Cairo'}
  input:focus{border-color:#f59e0b}
  button{width:100%;background:linear-gradient(135deg,#f59e0b,#d97706);border:none;border-radius:8px;padding:13px;color:#0a0f1a;font-weight:900;font-size:15px;cursor:pointer;font-family:'Cairo'}
  .err{background:#7f1d1d;border:1px solid #ef4444;color:#fca5a5;padding:10px;border-radius:8px;font-size:13px;margin-bottom:14px}
</style></head><body>
<div class="card">
  <div class="icon">🔑</div>
  <h1>Logicore Admin</h1>
  <p>لوحة إدارة التراخيص</p>
  {% if error %}<div class="err">{{ error }}</div>{% endif %}
  <form method="POST">
    <input type="password" name="password" placeholder="كلمة المرور" required>
    <button type="submit">دخول →</button>
  </form>
</div></body></html>
"""

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        if request.form.get("password") == ADMIN_PASSWORD:
            session["admin"] = True
            return redirect("/admin")
        return render_template_string(LOGIN_HTML, error="كلمة المرور خاطئة")
    return render_template_string(LOGIN_HTML, error=None)

@app.route("/admin/logout")
def admin_logout():
    session.clear()
    return redirect("/admin/login")

@app.route("/admin")
@admin_required
def admin_panel():
    with get_db() as db:
        licenses = db.execute("SELECT * FROM licenses ORDER BY id DESC").fetchall()
        logs     = db.execute("SELECT * FROM logs ORDER BY id DESC LIMIT 50").fetchall()
        stats    = {
            "total":   db.execute("SELECT COUNT(*) FROM licenses").fetchone()[0],
            "active":  db.execute("SELECT COUNT(*) FROM licenses WHERE is_active=1").fetchone()[0],
            "revoked": db.execute("SELECT COUNT(*) FROM licenses WHERE is_active=0").fetchone()[0],
            "expired": db.execute("SELECT COUNT(*) FROM licenses WHERE expires_at < ?",
                                  (datetime.datetime.utcnow().isoformat(),)).fetchone()[0],
        }
    now = datetime.datetime.utcnow().isoformat()
    return render_template_string(ADMIN_HTML, licenses=licenses, logs=logs, stats=stats, now=now, msg=None, msg_type=None)

@app.route("/admin/create", methods=["POST"])
@admin_required
def admin_create():
    client_name = request.form.get("client_name", "").strip()
    plan        = request.form.get("plan", "monthly")
    notes       = request.form.get("notes", "")
    days_map    = {"monthly": 30, "quarterly": 90, "yearly": 365, "lifetime": 36500}
    days        = days_map.get(plan, 30)
    key         = generate_key()
    created     = datetime.datetime.utcnow().isoformat()
    expires     = (datetime.datetime.utcnow() + datetime.timedelta(days=days)).isoformat()
    with get_db() as db:
        db.execute("INSERT INTO licenses (key, client_name, plan, created_at, expires_at, notes) VALUES (?,?,?,?,?,?)",
                   (key, client_name, plan, created, expires, notes))
        db.commit()
    return redirect(f"/admin?msg=تم إنشاء المفتاح: {key}&msg_type=success")

@app.route("/admin/revoke", methods=["POST"])
@admin_required
def admin_revoke():
    key = request.form.get("key", "")
    with get_db() as db:
        db.execute("UPDATE licenses SET is_active=0 WHERE key=?", (key,))
        db.commit()
    return redirect("/admin")

@app.route("/admin/activate", methods=["POST"])
@admin_required
def admin_activate():
    key = request.form.get("key", "")
    with get_db() as db:
        db.execute("UPDATE licenses SET is_active=1 WHERE key=?", (key,))
        db.commit()
    return redirect("/admin")

@app.route("/admin/reset-machine", methods=["POST"])
@admin_required
def admin_reset_machine():
    key = request.form.get("key", "")
    with get_db() as db:
        db.execute("UPDATE licenses SET machine_id=NULL WHERE key=?", (key,))
        db.commit()
    return redirect("/admin")

@app.route("/")
def index():
    return redirect("/admin/login")

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
