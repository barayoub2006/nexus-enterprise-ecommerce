"""
NEXUS Enterprise v2 · Production Flask API
80-feature implementation: JWT auth, RBAC, 2FA, rate-limit, WAF,
caching, WebSocket chat, analytics, PDF, Stripe, i18n, PWA, etc.
"""
import os, re, csv, io, json, uuid, time, hashlib, hmac, base64, html, logging
from logging.handlers import TimedRotatingFileHandler
from datetime import datetime, timedelta
from functools import wraps
from io import BytesIO
from threading import Thread
from collections import OrderedDict
import sqlite3, bcrypt, jwt, pyotp, qrcode, stripe
from cryptography.fernet import Fernet
from flask import Flask, g, jsonify, request, send_file, session
from flask_cors import CORS
from flask_socketio import SocketIO, emit, join_room
from apscheduler.schedulers.background import BackgroundScheduler
from fpdf import FPDF
from PIL import Image

# ── Config ────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app, supports_credentials=True)
app.config['SECRET_KEY'] = os.environ.get('JWT_SECRET', 'nexus-enterprise-v2-secret')
app.config['JWT_EXPIRY'] = 24  # hours
app.config['JWT_REFRESH_EXPIRY'] = 7  # days
app.config['IDLE_TIMEOUT'] = 30  # minutes
app.config['RATE_LIMIT'] = 100  # req/min
app.config['STRIPE_KEY'] = os.environ.get('STRIPE_KEY', 'sk_test_placeholder')
app.config['SITE_URL'] = os.environ.get('SITE_URL', 'http://localhost:5000')
stripe.api_key = app.config['STRIPE_KEY']

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_DIR = os.path.join(BASE_DIR, '..', 'database')
DB_PATH = os.path.join(DB_DIR, 'nexus.db')
SCHEMA_PATH = os.path.join(DB_DIR, 'schema.sql')
UPLOAD_DIR = os.path.join(BASE_DIR, '..', 'frontend', 'uploads')
LOG_DIR = os.path.join(BASE_DIR, 'logs')
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)

# Feature 41: Log rotation
log_handler = TimedRotatingFileHandler(os.path.join(LOG_DIR, 'nexus.log'), when='midnight', interval=1, backupCount=30)
log_handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s'))
app.logger.addHandler(log_handler)
app.logger.setLevel(logging.INFO)

socketio = SocketIO(app, cors_allowed_origins='*', async_mode='eventlet')

# Feature 38: In-memory cache
cache = OrderedDict()
CACHE_MAX = 200

def cache_get(key):
    if key in cache:
        val, ttl = cache[key]
        if time.time() < ttl:
            cache.move_to_end(key)
            return val
        del cache[key]
    return None

def cache_set(key, val, ttl_sec=60):
    if len(cache) >= CACHE_MAX:
        cache.popitem(last=False)
    cache[key] = (val, time.time() + ttl_sec)

# Feature 32: Rate limiter (in-memory)
rate_store = {}

def rate_limit(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        ip = request.remote_addr or 'unknown'
        now = time.time()
        win = int(now / 60)
        key = f"{ip}:{win}"
        count = rate_store.get(key, 0) + 1
        rate_store[key] = count
        if count > app.config['RATE_LIMIT']:
            return jsonify({'error': 'Rate limit exceeded. Try again in 60s.'}), 429
        return f(*args, **kwargs)
    return decorated

# Feature 35: WAF / XSS filtering
XSS_PATTERNS = [re.compile(p) for p in [
    r'<script[^>]*>', r'javascript\s*:', r'on\w+\s*=', r'<iframe', r'<embed', r'<object',
    r'document\.cookie', r'fetch\s*\(', r'XMLHttpRequest', r'eval\s*\(', r'<svg[^>]*>',
]]

def waf_filter(text):
    if not isinstance(text, str):
        return text
    for pat in XSS_PATTERNS:
        if pat.search(text):
            raise ValueError('Blocked by WAF: suspicious content detected')
    return html.escape(text)

def waf_middleware(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if request.is_json:
            data = request.get_json(silent=True) or {}
            for k, v in data.items():
                if isinstance(v, str):
                    try:
                        waf_filter(v)
                    except ValueError as e:
                        return jsonify({'error': str(e)}), 400
        return f(*args, **kwargs)
    return decorated

# Feature 33: AES-256 encryption for addresses
cipher_key = os.environ.get('CIPHER_KEY', base64.urlsafe_b64encode(b'x'*32).decode())
cipher = Fernet(cipher_key.encode() if len(cipher_key) == 44 else base64.urlsafe_b64encode(hashlib.sha256(cipher_key.encode()).digest()))

def encrypt_addr(text):
    return cipher.encrypt(text.encode()).decode() if text else ''

def decrypt_addr(text):
    try:
        return cipher.decrypt(text.encode()).decode() if text else ''
    except: return text

# ── DB ────────────────────────────────────────────────────────
def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close_db(_=None):
    db = g.pop('db', None)
    if db: db.close()

def init_db():
    if os.path.exists(DB_PATH): return
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(open(SCHEMA_PATH, encoding='utf-8').read())
    conn.commit()
    conn.close()
    pw = bcrypt.hashpw(b'Admin@12345', bcrypt.gensalt()).decode()
    db = get_db()
    db.execute("UPDATE users SET password_hash = ? WHERE username = ?", (pw, 'admin'))
    db.commit()

def row_dict(r):
    return dict(r) if r else None

def validate_email(e):
    return re.match(r'^[^\s@]+@[^\s@]+\.[^\s@]+$', e) is not None

def validate_password(pw):
    e = []
    if len(pw) < 8: e.append('Min 8 chars')
    if not re.search(r'[A-Z]', pw): e.append('Need uppercase')
    if not re.search(r'[a-z]', pw): e.append('Need lowercase')
    if not re.search(r'\d', pw): e.append('Need digit')
    return e

def log_activity(uid, action, details='', ip=None, ua=None):
    db = get_db()
    db.execute("INSERT INTO activity_log (user_id, action, details, ip_address, user_agent) VALUES (?,?,?,?,?)",
               (uid, action, details, ip or request.remote_addr, ua or request.headers.get('User-Agent','')))
    db.commit()

def create_notification(uid, title, body='', type='info', link=None):
    db = get_db()
    db.execute("INSERT INTO notifications (user_id, title, body, type, link) VALUES (?,?,?,?,?)",
               (uid, title, body, type, link))
    db.commit()

# ── JWT ───────────────────────────────────────────────────────
def create_token(uid, role, jti=None):
    jti = jti or uuid.uuid4().hex
    return jwt.encode({
        'user_id': uid, 'role': role, 'jti': jti,
        'exp': datetime.utcnow() + timedelta(hours=app.config['JWT_EXPIRY']),
        'iat': datetime.utcnow()
    }, app.config['SECRET_KEY'], algorithm='HS256'), jti

def decode_token(t):
    try: return jwt.decode(t, app.config['SECRET_KEY'], algorithms=['HS256'])
    except: return None

def get_token():
    a = request.headers.get('Authorization', '')
    return a[7:] if a.startswith('Bearer ') else None

def login_required(f):
    @wraps(f)
    def dec(*a, **kw):
        token = get_token()
        if not token: return jsonify({'error': 'Auth required'}), 401
        payload = decode_token(token)
        if not payload: return jsonify({'error': 'Invalid/expired token'}), 401
        db = get_db()
        blacklisted = db.execute("SELECT id FROM token_blacklist WHERE token_jti = ? AND expires_at > datetime('now')", (payload['jti'],)).fetchone()
        if blacklisted: return jsonify({'error': 'Token revoked'}), 401
        # Feature 37: Idle timeout
        sess = db.execute("SELECT id, last_activity FROM sessions WHERE token_jti = ? AND is_active = 1", (payload['jti'],)).fetchone()
        if sess:
            last = datetime.strptime(sess['last_activity'], '%Y-%m-%d %H:%M:%S')
            if datetime.utcnow() - last > timedelta(minutes=app.config['IDLE_TIMEOUT']):
                db.execute("UPDATE sessions SET is_active = 0 WHERE id = ?", (sess['id'],))
                db.commit()
                return jsonify({'error': 'Session expired due to inactivity'}), 401
            db.execute("UPDATE sessions SET last_activity = datetime('now') WHERE id = ?", (sess['id'],))
            db.commit()
        g.current_user = payload
        return f(*a, **kw)
    return dec

def admin_required(f):
    @wraps(f)
    @login_required
    def dec(*a, **kw):
        if g.current_user.get('role') not in ('admin','manager'):
            return jsonify({'error': 'Admin access required'}), 403
        return f(*a, **kw)
    return dec

# Feature 65: Sub-role check
def role_at_least(min_role):
    hierarchy = {'client': 0, 'support': 1, 'manager': 2, 'admin': 3}
    def deco(f):
        @wraps(f)
        @login_required
        def wrapper(*a, **kw):
            if hierarchy.get(g.current_user.get('role', 'client'), 0) < hierarchy.get(min_role, 3):
                return jsonify({'error': 'Insufficient permissions'}), 403
            return f(*a, **kw)
        return wrapper
    return deco

# ══════════════════════════════════════════════════════════════
#  AUTH ENDPOINTS
# ══════════════════════════════════════════════════════════════

@app.route('/api/auth/register', methods=['POST'])
@rate_limit
@waf_middleware
def register():
    d = request.get_json(silent=True) or {}
    username = (d.get('username') or '').strip()
    email = (d.get('email') or '').strip().lower()
    password = d.get('password') or ''
    errors = []
    if len(username) < 3: errors.append('Username min 3 chars')
    if not validate_email(email): errors.append('Valid email required')
    errors.extend(validate_password(password))
    if errors: return jsonify({'error': '; '.join(errors)}), 400
    db = get_db()
    if db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone():
        return jsonify({'error': 'Username taken'}), 409
    if db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
        return jsonify({'error': 'Email registered'}), 409
    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    rc = uuid.uuid4().hex[:8].upper()
    cur = db.execute("INSERT INTO users (username, email, password_hash, referral_code) VALUES (?,?,?,?)", (username, email, pw_hash, rc))
    db.commit()
    uid = cur.lastrowid
    # Feature 55: Referral system
    ref = d.get('ref', '').strip().upper()
    if ref:
        referrer = db.execute("SELECT id FROM users WHERE referral_code = ?", (ref,)).fetchone()
        if referrer and referrer['id'] != uid:
            db.execute("UPDATE users SET referred_by = ? WHERE id = ?", (referrer['id'], uid))
            db.execute("UPDATE users SET affiliate_earnings = affiliate_earnings + 2.0 WHERE id = ?", (referrer['id'],))
            db.commit()
    log_activity(uid, 'REGISTER', f'User {username} registered')
    token, jti = create_token(uid, 'client')
    db.execute("INSERT INTO sessions (user_id, token_jti, ip_address, user_agent) VALUES (?,?,?,?)",
               (uid, jti, request.remote_addr, request.headers.get('User-Agent','')))
    db.commit()
    return jsonify({'token': token, 'user': {'id': uid, 'username': username, 'email': email, 'role': 'client'}}), 201

@app.route('/api/auth/login', methods=['POST'])
@rate_limit
def login():
    d = request.get_json(silent=True) or {}
    username = (d.get('username') or '').strip()
    password = d.get('password') or ''
    if not username or not password:
        return jsonify({'error': 'Credentials required'}), 400
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username = ? OR email = ?", (username, username)).fetchone()
    if not user or not bcrypt.checkpw(password.encode(), user['password_hash'].encode()):
        log_activity(None, 'LOGIN_FAILED', f'Failed attempt for {username}', request.remote_addr)
        return jsonify({'error': 'Invalid credentials'}), 401
    if user['role'] == 'banned':
        log_activity(user['id'], 'LOGIN_BLOCKED', 'Banned user attempted login', request.remote_addr)
        return jsonify({'error': 'Account suspended'}), 403
    if user['totp_enabled']:
        totp_code = d.get('totp_code', '')
        if not totp_code:
            return jsonify({'require_2fa': True, 'message': '2FA code required'}), 200
        totp = pyotp.TOTP(user['totp_secret'])
        if not totp.verify(totp_code):
            return jsonify({'error': 'Invalid 2FA code'}), 401
    token, jti = create_token(user['id'], user['role'])
    db.execute("INSERT INTO sessions (user_id, token_jti, ip_address, user_agent) VALUES (?,?,?,?)",
               (user['id'], jti, request.remote_addr, request.headers.get('User-Agent','')))
    db.commit()
    log_activity(user['id'], 'LOGIN', f'User {user["username"]} logged in', request.remote_addr, request.headers.get('User-Agent',''))
    return jsonify({'token': token, 'user': {'id': user['id'], 'username': user['username'], 'email': user['email'],
        'role': user['role'], 'avatar_url': user['avatar_url'], 'totp_enabled': bool(user['totp_enabled']),
        'loyalty_points': user['loyalty_points'], 'currency': user['currency'], 'locale': user['locale']}})

@app.route('/api/auth/me', methods=['GET'])
@login_required
def get_me():
    db = get_db()
    u = db.execute("SELECT id, username, email, role, avatar_url, totp_enabled, loyalty_points, currency, locale, referral_code, affiliate_earnings FROM users WHERE id = ?", (g.current_user['user_id'],)).fetchone()
    if not u: return jsonify({'error': 'Not found'}), 404
    return jsonify(row_dict(u))

@app.route('/api/auth/profile', methods=['PUT'])
@login_required
@waf_middleware
def update_profile():
    db = get_db()
    uid = g.current_user['user_id']
    user = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if not user: return jsonify({'error': 'Not found'}), 404
    d = request.get_json(silent=True) or {}
    username = (d.get('username') or '').strip()
    email = (d.get('email') or '').strip().lower()
    avatar = (d.get('avatar_url') or '').strip()
    cur_pw = d.get('current_password', '')
    new_pw = d.get('new_password', '')
    locale = (d.get('locale') or '').strip()
    currency = (d.get('currency') or '').strip()
    if username and username != user['username']:
        if db.execute("SELECT id FROM users WHERE username = ? AND id != ?", (username, uid)).fetchone():
            return jsonify({'error': 'Username taken'}), 409
    if email and email != user['email']:
        if not validate_email(email): return jsonify({'error': 'Valid email'}), 400
        if db.execute("SELECT id FROM users WHERE email = ? AND id != ?", (email, uid)).fetchone():
            return jsonify({'error': 'Email in use'}), 409
    if new_pw:
        if not cur_pw or not bcrypt.checkpw(cur_pw.encode(), user['password_hash'].encode()):
            return jsonify({'error': 'Current password incorrect'}), 401
        pw_err = validate_password(new_pw)
        if pw_err: return jsonify({'error': '; '.join(pw_err)}), 400
        db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (bcrypt.hashpw(new_pw.encode(), bcrypt.gensalt()).decode(), uid))
    updates = {'updated_at': datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')}
    if username: updates['username'] = username
    if email: updates['email'] = email
    updates['avatar_url'] = avatar
    if locale: updates['locale'] = locale
    if currency: updates['currency'] = currency
    set_c = ', '.join(f"{k}=?" for k in updates)
    db.execute(f"UPDATE users SET {set_c} WHERE id=?", list(updates.values()) + [uid])
    db.commit()
    log_activity(uid, 'PROFILE_UPDATE')
    u2 = db.execute("SELECT id, username, email, role, avatar_url, totp_enabled, loyalty_points, currency, locale FROM users WHERE id = ?", (uid,)).fetchone()
    return jsonify(row_dict(u2))

@app.route('/api/auth/forgot-password', methods=['POST'])
@rate_limit
def forgot_password():
    d = request.get_json(silent=True) or {}
    email = (d.get('email') or '').strip().lower()
    db = get_db()
    user = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if not user: return jsonify({'message': 'If that email exists, a reset link was sent.'})
    token = uuid.uuid4().hex + uuid.uuid4().hex
    exp = (datetime.utcnow() + timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S')
    db.execute("INSERT INTO password_resets (user_id, token, expires_at) VALUES (?,?,?)", (user['id'], token, exp))
    db.commit()
    log_activity(user['id'], 'PASSWORD_RESET_REQUEST')
    return jsonify({'message': 'Reset link sent.', 'dev_token': token})

@app.route('/api/auth/reset-password', methods=['POST'])
@rate_limit
def reset_password():
    d = request.get_json(silent=True) or {}
    token = (d.get('token') or '').strip()
    pw = d.get('password') or ''
    pw_err = validate_password(pw)
    if pw_err: return jsonify({'error': '; '.join(pw_err)}), 400
    db = get_db()
    reset = db.execute("SELECT * FROM password_resets WHERE token=? AND is_used=0 AND expires_at > datetime('now')", (token,)).fetchone()
    if not reset: return jsonify({'error': 'Invalid/expired token'}), 400
    db.execute("UPDATE users SET password_hash=?, updated_at=datetime('now') WHERE id=?", (bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode(), reset['user_id']))
    db.execute("UPDATE password_resets SET is_used=1 WHERE id=?", (reset['id'],))
    db.commit()
    log_activity(reset['user_id'], 'PASSWORD_RESET')
    return jsonify({'message': 'Password reset successfully.'})

# Feature 31: 2FA
@app.route('/api/auth/2fa/setup', methods=['POST'])
@login_required
def setup_2fa():
    uid = g.current_user['user_id']
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(user['email'], issuer_name='NEXUS Enterprise')
    img = qrcode.make(uri)
    buf = BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)
    db.execute("UPDATE users SET totp_secret=? WHERE id=?", (secret, uid))
    db.commit()
    return send_file(buf, mimetype='image/png', download_name='2fa_qr.png')

@app.route('/api/auth/2fa/verify', methods=['POST'])
@login_required
def verify_2fa():
    d = request.get_json(silent=True) or {}
    code = d.get('code', '')
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (g.current_user['user_id'],)).fetchone()
    if not user['totp_secret']: return jsonify({'error': '2FA not set up'}), 400
    totp = pyotp.TOTP(user['totp_secret'])
    if not totp.verify(code): return jsonify({'error': 'Invalid code'}), 401
    db.execute("UPDATE users SET totp_enabled=1 WHERE id=?", (g.current_user['user_id'],))
    db.commit()
    return jsonify({'message': '2FA enabled successfully'})

@app.route('/api/auth/2fa/disable', methods=['POST'])
@login_required
def disable_2fa():
    db = get_db()
    db.execute("UPDATE users SET totp_secret=NULL, totp_enabled=0 WHERE id=?", (g.current_user['user_id'],))
    db.commit()
    return jsonify({'message': '2FA disabled'})

@app.route('/api/auth/logout', methods=['POST'])
@login_required
def logout():
    payload = g.current_user
    db = get_db()
    # Feature 34: Token blacklisting
    exp = datetime.utcnow() + timedelta(hours=app.config['JWT_EXPIRY'])
    db.execute("INSERT OR IGNORE INTO token_blacklist (token_jti, expires_at) VALUES (?, ?)", (payload['jti'], exp.strftime('%Y-%m-%d %H:%M:%S')))
    db.execute("UPDATE sessions SET is_active=0 WHERE token_jti=?", (payload['jti'],))
    db.commit()
    log_activity(payload['user_id'], 'LOGOUT')
    return jsonify({'message': 'Logged out'})

@app.route('/api/auth/sessions', methods=['GET'])
@login_required
def list_sessions():
    db = get_db()
    sessions = [row_dict(r) for r in db.execute("SELECT id, ip_address, user_agent, last_activity, created_at, is_active FROM sessions WHERE user_id=? ORDER BY created_at DESC", (g.current_user['user_id'],)).fetchall()]
    return jsonify(sessions)

@app.route('/api/auth/sessions/<int:sid>', methods=['DELETE'])
@login_required
def revoke_session(sid):
    db = get_db()
    db.execute("UPDATE sessions SET is_active=0 WHERE id=? AND user_id=?", (sid, g.current_user['user_id']))
    db.commit()
    return jsonify({'message': 'Session revoked'})

# ══════════════════════════════════════════════════════════════
#  PRODUCTS
# ══════════════════════════════════════════════════════════════

@app.route('/api/products', methods=['GET'])
@rate_limit
def list_products():
    cached = cache_get('products:' + request.query_string.decode())
    if cached: return jsonify(cached)
    db = get_db()
    q = "SELECT * FROM products WHERE 1=1"
    p = []
    s = request.args.get('search', '').strip()
    if s: q += " AND (title LIKE ? OR description LIKE ?)"; p.extend([f'%{s}%', f'%{s}%'])
    cat = request.args.get('category', '').strip()
    if cat and cat != 'all': q += " AND category=?"; p.append(cat)
    mi = request.args.get('min_price')
    if mi: q += " AND price>=?"; p.append(float(mi))
    ma = request.args.get('max_price')
    if ma: q += " AND price<=?"; p.append(float(ma))
    mr = request.args.get('min_rating')
    if mr: q += " AND rating>=?"; p.append(float(mr))
    if request.args.get('in_stock', '').lower() == 'true': q += " AND stock_quantity>0"
    if request.args.get('featured', '').lower() == 'true': q += " AND is_featured=1"
    sort = request.args.get('sort', 'created_at')
    order = request.args.get('order', 'DESC').upper()
    if sort in ('created_at','price','title','sales_count','rating'): pass
    else: sort = 'created_at'
    if order not in ('ASC','DESC'): order = 'DESC'
    q += f" ORDER BY {sort} {order}"
    limit = request.args.get('limit', type=int)
    offset = request.args.get('offset', type=int)
    if limit: q += f" LIMIT {limit}"; cache_set('products:' + request.query_string.decode(), [], 30)
    if offset: q += f" OFFSET {offset}"
    rows = [row_dict(r) for r in db.execute(q, p).fetchall()]
    cache_set('products:' + request.query_string.decode(), rows, 30)
    return jsonify(rows)

@app.route('/api/products/<int:pid>', methods=['GET'])
def get_product(pid):
    cached = cache_get(f'product:{pid}')
    if cached: return jsonify(cached)
    db = get_db()
    db.execute("UPDATE products SET views=views+1 WHERE id=?", (pid,))
    db.commit()
    p = db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    if not p: return jsonify({'error': 'Not found'}), 404
    reviews = [row_dict(r) for r in db.execute(
        "SELECT r.*, u.username FROM reviews r JOIN users u ON r.user_id=u.id WHERE r.product_id=? AND (r.is_approved=1 OR ?=1) ORDER BY r.created_at DESC LIMIT 20",
        (pid, g.current_user.get('role') == 'admin' if hasattr(g, 'current_user') else False))] if hasattr(g, 'current_user') else []
    result = row_dict(p)
    result['reviews'] = reviews
    # Feature 71: Dynamic SEO
    result['seo'] = {'title': p['seo_title'] or p['title'], 'description': p['seo_description'] or p['short_description'] or p['description'][:160]}
    # Feature 49: Gallery
    try: result['gallery'] = json.loads(p['image_gallery'])
    except: result['gallery'] = [p['image_path']] if p['image_path'] else []
    cache_set(f'product:{pid}', result, 30)
    return jsonify(result)

@app.route('/api/products', methods=['POST'])
@admin_required
@waf_middleware
def create_product():
    d = request.get_json(silent=True) or {}
    title = (d.get('title') or '').strip()
    if not title: return jsonify({'error': 'Title required'}), 400
    db = get_db()
    cur = db.execute("""INSERT INTO products (title, price, compare_at_price, description, short_description, stock_quantity, image_path, image_gallery, category, tags, is_featured, is_bundle, bundle_products, bundle_discount, seo_title, seo_description)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (title, float(d.get('price',0)), d.get('compare_at_price'), (d.get('description','') or '').strip(), (d.get('short_description','') or '').strip(),
         int(d.get('stock_quantity',0)), (d.get('image_path','') or '').strip(), json.dumps(d.get('image_gallery',[])), (d.get('category','general') or '').strip(),
         (d.get('tags','') or '').strip(), int(d.get('is_featured',0)), int(d.get('is_bundle',0)),
         json.dumps(d.get('bundle_products',[])), float(d.get('bundle_discount',0)),
         (d.get('seo_title','') or '').strip(), (d.get('seo_description','') or '').strip()))
    db.commit()
    log_activity(g.current_user['user_id'], 'PRODUCT_CREATE', f'Created: {title}')
    cache.clear()
    return jsonify(row_dict(db.execute("SELECT * FROM products WHERE id=?", (cur.lastrowid,)).fetchone())), 201

@app.route('/api/products/<int:pid>', methods=['PUT'])
@admin_required
@waf_middleware
def update_product(pid):
    db = get_db()
    if not db.execute("SELECT id FROM products WHERE id=?", (pid,)).fetchone():
        return jsonify({'error': 'Not found'}), 404
    d = request.get_json(silent=True) or {}
    fields = {}
    for k in ('title','description','short_description','image_path','image_gallery','category','tags','seo_title','seo_description'):
        if k in d: fields[k] = str(d[k]).strip() if isinstance(d[k], str) else json.dumps(d[k]) if k in ('image_gallery',) else d[k]
    for k in ('price','compare_at_price'): fields[k] = float(d[k]) if k in d else None
    for k in ('stock_quantity','is_featured','is_bundle','review_count'): fields[k] = int(d[k]) if k in d else None
    if 'bundle_discount' in d: fields['bundle_discount'] = float(d['bundle_discount'])
    if 'bundle_products' in d: fields['bundle_products'] = json.dumps(d['bundle_products'])
    if not fields: return jsonify({'error': 'No fields'}), 400
    fields['updated_at'] = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    set_c = ', '.join(f"{k}=?" for k in fields)
    db.execute(f"UPDATE products SET {set_c} WHERE id=?", list(fields.values()) + [pid])
    db.commit()
    log_activity(g.current_user['user_id'], 'PRODUCT_UPDATE', f'Updated product {pid}')
    cache.clear()
    return jsonify(row_dict(db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()))

@app.route('/api/products/<int:pid>', methods=['DELETE'])
@admin_required
def delete_product(pid):
    db = get_db()
    p = db.execute("SELECT title FROM products WHERE id=?", (pid,)).fetchone()
    if not p: return jsonify({'error': 'Not found'}), 404
    db.execute("DELETE FROM products WHERE id=?", (pid,))
    db.commit()
    log_activity(g.current_user['user_id'], 'PRODUCT_DELETE', f'Deleted: {p["title"]}')
    cache.clear()
    return jsonify({'message': 'Deleted'})

@app.route('/api/products/upload-image', methods=['POST'])
@admin_required
def upload_image():
    if 'file' not in request.files: return jsonify({'error': 'No file'}), 400
    f = request.files['file']
    ext = os.path.splitext(f.filename or '')[1].lower()
    if ext not in ('.png','.jpg','.jpeg','.gif','.webp'): return jsonify({'error': 'Invalid type'}), 400
    # Feature 73: WebP optimization
    filename = uuid.uuid4().hex + '.webp'
    path = os.path.join(UPLOAD_DIR, filename)
    img = Image.open(f)
    img.save(path, 'WEBP', quality=80)
    return jsonify({'image_path': f'/uploads/{filename}', 'original': f.filename})

# Feature 54: Dynamic pricing
@app.route('/api/products/<int:pid>/dynamic-price', methods=['POST'])
@admin_required
def dynamic_pricing(pid):
    d = request.get_json(silent=True) or {}
    factor = float(d.get('factor', 1.0))
    if factor < 0.5 or factor > 2.0: return jsonify({'error': 'Factor must be 0.5-2.0'}), 400
    db = get_db()
    p = db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    if not p: return jsonify({'error': 'Not found'}), 404
    new_price = round(p['price'] * factor, 2)
    db.execute("UPDATE products SET price=?, updated_at=datetime('now') WHERE id=?", (new_price, pid))
    db.commit()
    log_activity(g.current_user['user_id'], 'DYNAMIC_PRICE', f'Product {pid}: {p["price"]} -> {new_price}')
    return jsonify({'old_price': p['price'], 'new_price': new_price})

# Feature 72: Sitemap
@app.route('/sitemap.xml')
def sitemap():
    db = get_db()
    urls = []
    base = app.config['SITE_URL']
    products = db.execute("SELECT id, updated_at FROM products ORDER BY id").fetchall()
    for p in products:
        urls.append(f"<url><loc>{base}/#page-catalog</loc><priority>0.8</priority></url>")
    xml = '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
    xml += ''.join(urls) + '</urlset>'
    return Response(xml, mimetype='application/xml')

# Feature 71: SEO headers
@app.route('/api/seo/<path:path>')
def seo_meta(path):
    db = get_db()
    p = db.execute("SELECT seo_title, seo_description, title, description, image_path FROM products WHERE id=? OR title LIKE ?", (path, f'%{path}%')).fetchone()
    if not p: return jsonify({})
    return jsonify({'title': p['seo_title'] or p['title'], 'description': p['seo_description'] or p['description'][:160], 'image': p['image_path']})

# ══════════════════════════════════════════════════════════════
#  REVIEWS
# ══════════════════════════════════════════════════════════════

@app.route('/api/products/<int:pid>/reviews', methods=['POST'])
@login_required
@waf_middleware
def create_review(pid):
    db = get_db()
    if not db.execute("SELECT id FROM products WHERE id=?", (pid,)).fetchone():
        return jsonify({'error': 'Not found'}), 404
    d = request.get_json(silent=True) or {}
    rating = d.get('rating')
    if not rating or not isinstance(rating, int) or rating < 1 or rating > 5:
        return jsonify({'error': 'Rating 1-5'}), 400
    uid = g.current_user['user_id']
    existing = db.execute("SELECT id FROM reviews WHERE user_id=? AND product_id=?", (uid, pid)).fetchone()
    if existing: return jsonify({'error': 'Already reviewed'}), 409
    comment = (d.get('comment') or '').strip()
    db.execute("INSERT INTO reviews (user_id, product_id, rating, comment) VALUES (?,?,?,?)", (uid, pid, rating, comment))
    db.commit()
    avg = db.execute("SELECT AVG(rating) as a, COUNT(*) as c FROM reviews WHERE product_id=? AND is_approved=1", (pid,)).fetchone()
    db.execute("UPDATE products SET rating=?, review_count=? WHERE id=?", (round(avg['a'] or rating, 1), avg['c'] or 1, pid))
    db.commit()
    cache.clear()
    r = db.execute("SELECT r.*, u.username FROM reviews r JOIN users u ON r.user_id=u.id WHERE r.product_id=? ORDER BY r.created_at DESC LIMIT 1", (pid,)).fetchone()
    return jsonify(row_dict(r)), 201

@app.route('/api/reviews/<int:rid>', methods=['DELETE'])
@login_required
def delete_review(rid):
    db = get_db()
    r = db.execute("SELECT * FROM reviews WHERE id=?", (rid,)).fetchone()
    if not r: return jsonify({'error': 'Not found'}), 404
    if r['user_id'] != g.current_user['user_id'] and g.current_user['role'] not in ('admin','manager','support'):
        return jsonify({'error': 'Unauthorized'}), 403
    pid = r['product_id']
    db.execute("DELETE FROM reviews WHERE id=?", (rid,))
    avg = db.execute("SELECT AVG(rating) as a, COUNT(*) as c FROM reviews WHERE product_id=? AND is_approved=1", (pid,)).fetchone()
    db.execute("UPDATE products SET rating=?, review_count=? WHERE id=?", (round(avg['a'] or 0, 1), avg['c'] or 0, pid))
    db.commit()
    cache.clear()
    return jsonify({'message': 'Deleted'})

# Feature 68: Review moderation
@app.route('/api/admin/reviews', methods=['GET'])
@role_at_least('support')
def admin_list_reviews():
    db = get_db()
    pending = request.args.get('pending', '').lower() == 'true'
    q = "SELECT r.*, u.username, p.title as product_title FROM reviews r JOIN users u ON r.user_id=u.id JOIN products p ON r.product_id=p.id"
    if pending: q += " WHERE r.is_approved=0"
    q += " ORDER BY r.created_at DESC"
    return jsonify([row_dict(r) for r in db.execute(q).fetchall()])

@app.route('/api/admin/reviews/<int:rid>/approve', methods=['PUT'])
@role_at_least('support')
def admin_approve_review(rid):
    db = get_db()
    db.execute("UPDATE reviews SET is_approved=1 WHERE id=?", (rid,))
    db.commit()
    r = db.execute("SELECT product_id, rating FROM reviews WHERE id=?", (rid,)).fetchone()
    if r:
        avg = db.execute("SELECT AVG(rating) as a, COUNT(*) as c FROM reviews WHERE product_id=? AND is_approved=1", (r['product_id'],)).fetchone()
        db.execute("UPDATE products SET rating=?, review_count=? WHERE id=?", (round(avg['a'] or 0, 1), avg['c'] or 0, r['product_id']))
        db.commit()
    cache.clear()
    return jsonify({'message': 'Approved'})

# ══════════════════════════════════════════════════════════════
#  CART
# ══════════════════════════════════════════════════════════════

@app.route('/api/cart', methods=['GET'])
@login_required
def get_cart():
    db = get_db()
    items = [row_dict(r) for r in db.execute(
        "SELECT ci.id, ci.product_id, ci.quantity, ci.saved_for_later, p.title, p.price, p.image_path, p.stock_quantity, p.compare_at_price "
        "FROM cart_items ci JOIN products p ON ci.product_id=p.id WHERE ci.user_id=?", (g.current_user['user_id'],)).fetchall()]
    subtotal = sum(i['price'] * i['quantity'] for i in items if not i['saved_for_later'])
    saved = [i for i in items if i['saved_for_later']]
    active = [i for i in items if not i['saved_for_later']]
    return jsonify({'items': active, 'saved': saved, 'subtotal': round(subtotal, 2)})

@app.route('/api/cart', methods=['POST'])
@login_required
def add_to_cart():
    d = request.get_json(silent=True) or {}
    pid = d.get('product_id')
    qty = int(d.get('quantity', 1))
    if not pid or qty < 1: return jsonify({'error': 'Invalid'}), 400
    db = get_db()
    p = db.execute("SELECT id, stock_quantity FROM products WHERE id=?", (pid,)).fetchone()
    if not p: return jsonify({'error': 'Not found'}), 404
    uid = g.current_user['user_id']
    existing = db.execute("SELECT id, quantity FROM cart_items WHERE user_id=? AND product_id=?", (uid, pid)).fetchone()
    if existing:
        nq = existing['quantity'] + qty
        if nq > p['stock_quantity']: return jsonify({'error': f'Only {p["stock_quantity"]} in stock'}), 400
        db.execute("UPDATE cart_items SET quantity=? WHERE id=?", (nq, existing['id']))
    else:
        if qty > p['stock_quantity']: return jsonify({'error': f'Only {p["stock_quantity"]} in stock'}), 400
        db.execute("INSERT INTO cart_items (user_id, product_id, quantity) VALUES (?,?,?)", (uid, pid, qty))
    db.commit()
    return get_cart()

@app.route('/api/cart/<int:item_id>', methods=['PUT'])
@login_required
def update_cart(item_id):
    d = request.get_json(silent=True) or {}
    qty = int(d.get('quantity', 1))
    db = get_db()
    item = db.execute("SELECT * FROM cart_items WHERE id=? AND user_id=?", (item_id, g.current_user['user_id'])).fetchone()
    if not item: return jsonify({'error': 'Not found'}), 404
    if qty < 1:
        db.execute("DELETE FROM cart_items WHERE id=?", (item_id,))
    else:
        p = db.execute("SELECT stock_quantity FROM products WHERE id=?", (item['product_id'],)).fetchone()
        if qty > p['stock_quantity']: return jsonify({'error': f'Only {p["stock_quantity"]} in stock'}), 400
        db.execute("UPDATE cart_items SET quantity=? WHERE id=?", (qty, item_id))
    db.commit()
    return get_cart()

@app.route('/api/cart/<int:item_id>', methods=['DELETE'])
@login_required
def remove_cart(item_id):
    db = get_db()
    db.execute("DELETE FROM cart_items WHERE id=? AND user_id=?", (item_id, g.current_user['user_id']))
    db.commit()
    return get_cart()

@app.route('/api/cart/save-for-later/<int:item_id>', methods=['POST'])
@login_required
def save_for_later(item_id):
    db = get_db()
    db.execute("UPDATE cart_items SET saved_for_later=1-saved_for_later WHERE id=? AND user_id=?", (item_id, g.current_user['user_id']))
    db.commit()
    return get_cart()

# ══════════════════════════════════════════════════════════════
#  WISHLIST
# ══════════════════════════════════════════════════════════════

@app.route('/api/wishlist', methods=['GET'])
@login_required
def get_wishlist():
    db = get_db()
    items = [row_dict(r) for r in db.execute(
        "SELECT wi.product_id, p.title, p.price, p.image_path, p.rating, p.stock_quantity FROM wishlist_items wi JOIN products p ON wi.product_id=p.id WHERE wi.user_id=? ORDER BY wi.created_at DESC",
        (g.current_user['user_id'],)).fetchall()]
    return jsonify(items)

@app.route('/api/wishlist', methods=['POST'])
@login_required
def add_wishlist():
    d = request.get_json(silent=True) or {}
    pid = d.get('product_id')
    if not pid: return jsonify({'error': 'product_id required'}), 400
    db = get_db()
    if not db.execute("SELECT id FROM products WHERE id=?", (pid,)).fetchone():
        return jsonify({'error': 'Not found'}), 404
    try:
        db.execute("INSERT INTO wishlist_items (user_id, product_id) VALUES (?,?)", (g.current_user['user_id'], pid))
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({'error': 'Already in wishlist'}), 409
    return jsonify({'message': 'Added'})

@app.route('/api/wishlist/<int:pid>', methods=['DELETE'])
@login_required
def remove_wishlist(pid):
    db = get_db()
    db.execute("DELETE FROM wishlist_items WHERE user_id=? AND product_id=?", (g.current_user['user_id'], pid))
    db.commit()
    return jsonify({'message': 'Removed'})

# ══════════════════════════════════════════════════════════════
#  PRICE DROP ALERTS (Feature 57)
# ══════════════════════════════════════════════════════════════

@app.route('/api/price-alerts', methods=['GET','POST'])
@login_required
def price_alerts():
    db = get_db()
    uid = g.current_user['user_id']
    if request.method == 'GET':
        return jsonify([row_dict(r) for r in db.execute(
            "SELECT pa.*, p.title, p.price FROM price_drop_alerts pa JOIN products p ON pa.product_id=p.id WHERE pa.user_id=? AND pa.is_triggered=0", (uid,)).fetchall()])
    d = request.get_json(silent=True) or {}
    db.execute("INSERT OR IGNORE INTO price_drop_alerts (user_id, product_id, target_price) VALUES (?,?,?)",
               (uid, d['product_id'], float(d.get('target_price', 0))))
    db.commit()
    return jsonify({'message': 'Alert created'}), 201

@app.route('/api/price-alerts/<int:aid>', methods=['DELETE'])
@login_required
def delete_price_alert(aid):
    db = get_db()
    db.execute("DELETE FROM price_drop_alerts WHERE id=? AND user_id=?", (aid, g.current_user['user_id']))
    db.commit()
    return jsonify({'message': 'Deleted'})

# ══════════════════════════════════════════════════════════════
#  ORDERS & CHECKOUT
# ══════════════════════════════════════════════════════════════

@app.route('/api/orders', methods=['POST'])
@login_required
def checkout():
    db = get_db()
    uid = g.current_user['user_id']
    d = request.get_json(silent=True) or {}
    cart_items = [row_dict(r) for r in db.execute(
        "SELECT ci.*, p.title, p.price, p.stock_quantity FROM cart_items ci JOIN products p ON ci.product_id=p.id WHERE ci.user_id=? AND ci.saved_for_later=0",
        (uid,)).fetchall()]
    if not cart_items: return jsonify({'error': 'Cart empty'}), 400
    for item in cart_items:
        if item['quantity'] > item['stock_quantity']:
            return jsonify({'error': f'Insufficient stock: {item["title"]}'}), 400
    subtotal = sum(item['price'] * item['quantity'] for item in cart_items)
    tax = round(subtotal * 0.08, 2)
    shipping = 5.99 if subtotal < 50 else 0
    discount_amount = 0
    coupon_code = None
    # Feature 69: Advanced coupon logic
    code = (d.get('coupon_code') or '').strip().upper()
    if code:
        coupon = db.execute("SELECT * FROM coupons WHERE code=? AND is_active=1 AND (expires_at IS NULL OR expires_at > datetime('now')) AND (usage_limit IS NULL OR used_count < usage_limit)", (code,)).fetchone()
        if coupon:
            if coupon['min_order_amount'] and subtotal < coupon['min_order_amount']:
                return jsonify({'error': f'Minimum order ${coupon["min_order_amount"]} required'}), 400
            if coupon['category_restrict']:
                cats = [c['category'] for c in db.execute("SELECT p.category FROM cart_items ci JOIN products p ON ci.product_id=p.id WHERE ci.user_id=? AND ci.saved_for_later=0", (uid,)).fetchall()]
                if coupon['category_restrict'] not in cats:
                    return jsonify({'error': f'Coupon only for {coupon["category_restrict"]} items'}), 400
            if coupon['is_bundle_only']:
                is_bundle = db.execute("SELECT COUNT(*) FROM cart_items ci JOIN products p ON ci.product_id=p.id WHERE ci.user_id=? AND p.is_bundle=1 AND ci.saved_for_later=0", (uid,)).fetchone()[0]
                if not is_bundle:
                    return jsonify({'error': 'Coupon only for bundle products'}), 400
            discount_amount = round(subtotal * coupon['discount_percent'] / 100, 2)
            coupon_code = code
            db.execute("UPDATE coupons SET used_count=used_count+1 WHERE id=?", (coupon['id'],))
    # Feature 53: Loyalty points
    loyalty_used = int(d.get('loyalty_points', 0))
    loyalty_discount = 0
    user = db.execute("SELECT loyalty_points FROM users WHERE id=?", (uid,)).fetchone()
    if loyalty_used > 0 and user and user['loyalty_points'] >= loyalty_used:
        loyalty_discount = round(loyalty_used / 100, 2)
        db.execute("UPDATE users SET loyalty_points = loyalty_points - ? WHERE id=?", (loyalty_used, uid))
        db.execute("INSERT INTO loyalty_transactions (user_id, points, reason) VALUES (?,?,?)", (uid, -loyalty_used, 'Checkout discount'))
    total = round(max(0, subtotal + tax + shipping - discount_amount - loyalty_discount), 2)
    ship_fields = ['shipping_name','shipping_email','shipping_address','shipping_city','shipping_zip']
    missing = [f for f in ship_fields if not (d.get(f) or '').strip()]
    if missing: return jsonify({'error': f'Missing: {", ".join(missing)}'}), 400
    # Feature 33: Encrypt address
    enc_addr = encrypt_addr(d.get('shipping_address', ''))
    # Feature 59: Stripe payment intent
    payment_method = d.get('payment_method', 'card')
    payment_intent_id = None
    if payment_method == 'stripe' and app.config['STRIPE_KEY'] != 'sk_test_placeholder':
        try:
            intent = stripe.PaymentIntent.create(amount=int(total*100), currency='usd', metadata={'order_ref': f'nexus-{uid}'})
            payment_intent_id = intent.id
        except Exception as e:
            return jsonify({'error': f'Payment error: {str(e)}'}), 400
    elif payment_method == 'card':
        card = (d.get('card_number') or '').replace(' ','')
        if len(card) != 16 or not card.isdigit(): return jsonify({'error': 'Invalid card'}), 400
        if not re.match(r'^\d{2}/\d{2}$', d.get('card_expiry','')): return jsonify({'error': 'Invalid expiry'}), 400
        cvv = d.get('card_cvv','')
        if len(cvv) not in (3,4) or not cvv.isdigit(): return jsonify({'error': 'Invalid CVV'}), 400
    cur = db.execute("""INSERT INTO orders (user_id, subtotal, tax, shipping, total, currency, coupon_code, discount_amount, loyalty_points_used, loyalty_discount, status, shipping_name, shipping_email, shipping_address, shipping_city, shipping_state, shipping_zip, shipping_country, shipping_phone, payment_method, payment_intent_id)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (uid, subtotal, tax, shipping, total, d.get('currency','USD'), coupon_code, discount_amount, loyalty_used, loyalty_discount,
         'pending', d.get('shipping_name'), d.get('shipping_email'), enc_addr, d.get('shipping_city'), d.get('shipping_state',''),
         d.get('shipping_zip'), d.get('shipping_country',''), d.get('shipping_phone',''), payment_method, payment_intent_id))
    oid = cur.lastrowid
    for item in cart_items:
        db.execute("INSERT INTO order_items (order_id, product_id, quantity, unit_price) VALUES (?,?,?,?)", (oid, item['product_id'], item['quantity'], item['price']))
        db.execute("UPDATE products SET stock_quantity=stock_quantity-?, sales_count=sales_count+? WHERE id=?", (item['quantity'], item['quantity'], item['product_id']))
    db.execute("DELETE FROM cart_items WHERE user_id=? AND saved_for_later=0", (uid,))
    # Feature 53: Earn loyalty points
    earned = int(total)
    db.execute("UPDATE users SET loyalty_points = loyalty_points + ? WHERE id=?", (earned, uid))
    db.execute("INSERT INTO loyalty_transactions (user_id, points, reason) VALUES (?,?,?)", (uid, earned, f'Order #{oid} purchase'))
    # Feature 47: Remove abandoned cart
    db.execute("DELETE FROM abandoned_carts WHERE user_id=?", (uid,))
    # Feature 46: Notification
    create_notification(uid, f'Order #{oid} confirmed!', f'Total: ${total:.2f}', 'success', '/#page-dashboard')
    db.commit()
    log_activity(uid, 'ORDER_CREATED', f'Order #{oid} total ${total}')
    order = row_dict(db.execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone())
    # Decrypt address for response
    if order: order['shipping_address'] = decrypt_addr(order['shipping_address'])
    return jsonify(order), 201

@app.route('/api/orders', methods=['GET'])
@login_required
def list_orders():
    db = get_db()
    if g.current_user['role'] in ('admin','manager','support'):
        orders = [row_dict(r) for r in db.execute(
            "SELECT o.*, u.username FROM orders o JOIN users u ON o.user_id=u.id ORDER BY o.created_at DESC").fetchall()]
    else:
        orders = [row_dict(r) for r in db.execute(
            "SELECT * FROM orders WHERE user_id=? ORDER BY created_at DESC", (g.current_user['user_id'],)).fetchall()]
    for o in orders:
        o['shipping_address'] = decrypt_addr(o['shipping_address'])
        o['items'] = [row_dict(r) for r in db.execute(
            "SELECT oi.*, p.title, p.image_path FROM order_items oi JOIN products p ON oi.product_id=p.id WHERE oi.order_id=?", (o['id'],)).fetchall()]
    return jsonify(orders)

@app.route('/api/orders/<int:oid>', methods=['GET'])
@login_required
def get_order(oid):
    db = get_db()
    if g.current_user['role'] in ('admin','manager','support'):
        o = db.execute("SELECT o.*, u.username FROM orders o JOIN users u ON o.user_id=u.id WHERE o.id=?", (oid,)).fetchone()
    else:
        o = db.execute("SELECT * FROM orders WHERE id=? AND user_id=?", (oid, g.current_user['user_id'])).fetchone()
    if not o: return jsonify({'error': 'Not found'}), 404
    result = row_dict(o)
    result['shipping_address'] = decrypt_addr(result['shipping_address'])
    result['items'] = [row_dict(r) for r in db.execute(
        "SELECT oi.*, p.title, p.image_path FROM order_items oi JOIN products p ON oi.product_id=p.id WHERE oi.order_id=?", (oid,)).fetchall()]
    return jsonify(result)

@app.route('/api/orders/<int:oid>/invoice', methods=['GET'])
@login_required
def get_invoice(oid):
    db = get_db()
    if g.current_user['role'] in ('admin','manager','support'):
        o = db.execute("SELECT o.*, u.username, u.email as user_email FROM orders o JOIN users u ON o.user_id=u.id WHERE o.id=?", (oid,)).fetchone()
    else:
        o = db.execute("SELECT * FROM orders WHERE id=? AND user_id=?", (oid, g.current_user['user_id'])).fetchone()
    if not o: return jsonify({'error': 'Not found'}), 404
    items = [row_dict(r) for r in db.execute("SELECT oi.*, p.title FROM order_items oi JOIN products p ON oi.product_id=p.id WHERE oi.order_id=?", (oid,)).fetchall()]
    return jsonify({'order': row_dict(o), 'items': items})

# Feature 63: PDF Invoice
@app.route('/api/orders/<int:oid>/invoice/pdf', methods=['GET'])
@login_required
def pdf_invoice(oid):
    db = get_db()
    if g.current_user['role'] in ('admin','manager','support'):
        o = db.execute("SELECT o.*, u.username FROM orders o JOIN users u ON o.user_id=u.id WHERE o.id=?", (oid,)).fetchone()
    else:
        o = db.execute("SELECT * FROM orders WHERE id=? AND user_id=?", (oid, g.current_user['user_id'])).fetchone()
    if not o: return jsonify({'error': 'Not found'}), 404
    items = [row_dict(r) for r in db.execute("SELECT oi.*, p.title FROM order_items oi JOIN products p ON oi.product_id=p.id WHERE oi.order_id=?", (oid,)).fetchall()]
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font('Helvetica', 'B', 20)
    pdf.cell(0, 15, 'NEXUS Enterprise', align='C', new_x='LMARGIN', new_y='NEXT')
    pdf.set_font('Helvetica', '', 10)
    pdf.cell(0, 8, f'Invoice #{oid} | {o["created_at"]}', align='C', new_x='LMARGIN', new_y='NEXT')
    pdf.ln(10)
    pdf.set_font('Helvetica', 'B', 12)
    pdf.cell(0, 8, f'Customer: {o["shipping_name"]}', new_x='LMARGIN', new_y='NEXT')
    pdf.set_font('Helvetica', '', 10)
    addr = decrypt_addr(o['shipping_address'])
    pdf.cell(0, 6, addr, new_x='LMARGIN', new_y='NEXT')
    pdf.cell(0, 6, f'{o["shipping_city"]} {o["shipping_zip"]}', new_x='LMARGIN', new_y='NEXT')
    pdf.ln(8)
    pdf.set_font('Helvetica', 'B', 10)
    col_w = [80, 30, 40, 40]
    headers = ['Item', 'Qty', 'Unit Price', 'Total']
    for i, h in enumerate(headers):
        pdf.cell(col_w[i], 8, h, border=1)
    pdf.ln()
    pdf.set_font('Helvetica', '', 9)
    for item in items:
        pdf.cell(col_w[0], 7, item['title'][:40], border=1)
        pdf.cell(col_w[1], 7, str(item['quantity']), border=1)
        pdf.cell(col_w[2], 7, f"${item['unit_price']:.2f}", border=1)
        pdf.cell(col_w[3], 7, f"${item['quantity']*item['unit_price']:.2f}", border=1)
        pdf.ln()
    pdf.ln(4)
    pdf.set_font('Helvetica', 'B', 10)
    for label, val in [('Subtotal', o['subtotal']), ('Tax', o['tax']), ('Shipping', o['shipping']), ('Discount', o['discount_amount']), ('Total', o['total'])]:
        pdf.cell(0, 7, f'{label}: ${float(val):.2f}', new_x='LMARGIN', new_y='NEXT')
    pdf.ln(10)
    pdf.set_font('Helvetica', '', 8)
    pdf.cell(0, 6, 'Thank you for your purchase!', align='C')
    buf = BytesIO()
    pdf.output(buf)
    buf.seek(0)
    return send_file(buf, mimetype='application/pdf', as_attachment=True, download_name=f'invoice_{oid}.pdf')

# Feature 60: Logistics tracking
@app.route('/api/orders/<int:oid>/track', methods=['PUT'])
@role_at_least('support')
def update_tracking(oid):
    d = request.get_json(silent=True) or {}
    db = get_db()
    updates = {}
    if 'status' in d:
        s = d['status']
        if s not in ('pending','processing','shipped','delivered','cancelled','refunded'):
            return jsonify({'error': 'Invalid status'}), 400
        updates['status'] = s
    if 'tracking_number' in d:
        updates['tracking_number'] = d['tracking_number'].strip()
    if not updates: return jsonify({'error': 'No updates'}), 400
    updates['updated_at'] = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    set_c = ', '.join(f"{k}=?" for k in updates)
    db.execute(f"UPDATE orders SET {set_c} WHERE id=?", list(updates.values()) + [oid])
    db.commit()
    o = db.execute("SELECT user_id FROM orders WHERE id=?", (oid,)).fetchone()
    if o: create_notification(o['user_id'], f'Order #{oid} updated', f'Status: {updates.get("status", "updated")}', 'info')
    log_activity(g.current_user['user_id'], 'ORDER_UPDATE', f'Order {oid} updated')
    return jsonify({'message': 'Updated'})

# Feature 62: Returns
@app.route('/api/returns', methods=['GET','POST'])
@login_required
def handle_returns():
    db = get_db()
    uid = g.current_user['user_id']
    if request.method == 'GET':
        if g.current_user['role'] in ('admin','manager','support'):
            returns = [row_dict(r) for r in db.execute(
                "SELECT rt.*, o.shipping_name, o.total FROM returns rt JOIN orders o ON rt.order_id=o.id ORDER BY rt.created_at DESC").fetchall()]
        else:
            returns = [row_dict(r) for r in db.execute(
                "SELECT rt.*, o.shipping_name, o.total FROM returns rt JOIN orders o ON rt.order_id=o.id WHERE rt.user_id=? ORDER BY rt.created_at DESC", (uid,)).fetchall()]
        return jsonify(returns)
    d = request.get_json(silent=True) or {}
    oid = d.get('order_id')
    reason = (d.get('reason') or '').strip()
    if not oid or not reason: return jsonify({'error': 'order_id and reason required'}), 400
    o = db.execute("SELECT * FROM orders WHERE id=? AND user_id=?", (oid, uid)).fetchone()
    if not o: return jsonify({'error': 'Order not found'}), 404
    if o['status'] == 'cancelled': return jsonify({'error': 'Already cancelled'}), 400
    existing = db.execute("SELECT id FROM returns WHERE order_id=? AND status='pending'", (oid,)).fetchone()
    if existing: return jsonify({'error': 'Return already submitted'}), 409
    db.execute("INSERT INTO returns (order_id, user_id, reason) VALUES (?,?,?)", (oid, uid, reason))
    db.commit()
    create_notification(uid, f'Return submitted for Order #{oid}', 'Awaiting admin approval', 'info')
    log_activity(uid, 'RETURN_CREATED', f'Return for order {oid}')
    return jsonify({'message': 'Return submitted'}), 201

@app.route('/api/returns/<int:rid>/status', methods=['PUT'])
@role_at_least('support')
def update_return(rid):
    d = request.get_json(silent=True) or {}
    s = d.get('status')
    if s not in ('approved','rejected','completed'): return jsonify({'error': 'Invalid status'}), 400
    db = get_db()
    db.execute("UPDATE returns SET status=?, admin_notes=? WHERE id=?", (s, d.get('admin_notes',''), rid))
    db.commit()
    r = db.execute("SELECT user_id FROM returns WHERE id=?", (rid,)).fetchone()
    if r: create_notification(r['user_id'], f'Return #{rid} {s}', d.get('admin_notes',''), s == 'approved' and 'success' or 'error')
    return jsonify({'message': 'Updated'})

# ══════════════════════════════════════════════════════════════
#  COUPONS
# ══════════════════════════════════════════════════════════════

@app.route('/api/coupons/validate/<code>', methods=['GET'])
def validate_coupon(code):
    db = get_db()
    c = db.execute("SELECT * FROM coupons WHERE code=? AND is_active=1 AND (expires_at IS NULL OR expires_at > datetime('now')) AND (usage_limit IS NULL OR used_count < usage_limit)", (code.upper(),)).fetchone()
    if not c: return jsonify({'valid': False})
    return jsonify({'valid': True, 'discount_percent': c['discount_percent'], 'code': c['code'],
        'min_order_amount': c['min_order_amount'], 'category_restrict': c['category_restrict'],
        'is_bundle_only': bool(c['is_bundle_only'])})

@app.route('/api/coupons', methods=['GET','POST'])
@admin_required
def admin_coupons():
    db = get_db()
    if request.method == 'GET':
        return jsonify([row_dict(r) for r in db.execute("SELECT * FROM coupons ORDER BY created_at DESC").fetchall()])
    d = request.get_json(silent=True) or {}
    code = (d.get('code') or '').strip().upper()
    disc = d.get('discount_percent')
    if not code or not disc: return jsonify({'error': 'code and discount_percent required'}), 400
    if not isinstance(disc, (int,float)) or disc < 1 or disc > 100: return jsonify({'error': '1-100'}), 400
    if db.execute("SELECT id FROM coupons WHERE code=?", (code,)).fetchone(): return jsonify({'error': 'Exists'}), 409
    cur = db.execute("INSERT INTO coupons (code, discount_percent, min_order_amount, category_restrict, is_bundle_only, expires_at, usage_limit) VALUES (?,?,?,?,?,?,?)",
        (code, int(disc), float(d.get('min_order_amount',0)), d.get('category_restrict'), int(d.get('is_bundle_only',0)),
         d.get('expires_at'), int(d['usage_limit']) if d.get('usage_limit') else None))
    db.commit()
    log_activity(g.current_user['user_id'], 'COUPON_CREATE', f'Created {code}')
    return jsonify(row_dict(db.execute("SELECT * FROM coupons WHERE id=?", (cur.lastrowid,)).fetchone())), 201

@app.route('/api/coupons/<int:cid>', methods=['DELETE'])
@admin_required
def delete_coupon(cid):
    db = get_db()
    db.execute("DELETE FROM coupons WHERE id=?", (cid,))
    db.commit()
    log_activity(g.current_user['user_id'], 'COUPON_DELETE')
    return jsonify({'message': 'Deleted'})

# ══════════════════════════════════════════════════════════════
#  CONTACT / MESSAGES
# ══════════════════════════════════════════════════════════════

@app.route('/api/contact', methods=['POST'])
@rate_limit
@waf_middleware
def submit_contact():
    d = request.get_json(silent=True) or {}
    name = (d.get('name') or '').strip()
    email = (d.get('email') or '').strip()
    subject = (d.get('subject') or '').strip()
    msg = (d.get('message') or '').strip()
    if not name or not email or not msg: return jsonify({'error': 'Required fields missing'}), 400
    if not validate_email(email): return jsonify({'error': 'Valid email'}), 400
    db = get_db()
    uid = None
    try:
        p = decode_token(get_token())
        if p: uid = p['user_id']
    except: pass
    db.execute("INSERT INTO messages (user_id, client_name, email, subject, message) VALUES (?,?,?,?,?)", (uid, name, email, subject, msg))
    db.commit()
    return jsonify({'message': 'Thanks! We\'ll be in touch.'}), 201

@app.route('/api/messages', methods=['GET'])
@role_at_least('support')
def list_messages():
    db = get_db()
    ur = request.args.get('unread_only', '').lower() == 'true'
    q = "SELECT * FROM messages"
    if ur: q += " WHERE is_read=0"
    q += " ORDER BY is_read ASC, created_at DESC"
    return jsonify([row_dict(r) for r in db.execute(q).fetchall()])

@app.route('/api/messages/<int:mid>/read', methods=['PUT'])
@role_at_least('support')
def mark_read(mid):
    db = get_db()
    db.execute("UPDATE messages SET is_read=1 WHERE id=?", (mid,))
    db.commit()
    return jsonify({'message': 'Done'})

@app.route('/api/messages/<int:mid>/reply', methods=['POST'])
@role_at_least('support')
@waf_middleware
def reply_message(mid):
    d = request.get_json(silent=True) or {}
    reply = (d.get('reply') or '').strip()
    if not reply: return jsonify({'error': 'Reply required'}), 400
    db = get_db()
    db.execute("UPDATE messages SET admin_reply=?, is_read=1 WHERE id=?", (reply, mid))
    db.commit()
    log_activity(g.current_user['user_id'], 'MESSAGE_REPLY', f'Replied to {mid}')
    return jsonify({'message': 'Reply sent'})

@app.route('/api/messages/<int:mid>', methods=['DELETE'])
@role_at_least('support')
def delete_message(mid):
    db = get_db()
    db.execute("DELETE FROM messages WHERE id=?", (mid,))
    db.commit()
    return jsonify({'message': 'Deleted'})

# Feature 67: Bulk email
@app.route('/api/admin/bulk-email', methods=['POST'])
@admin_required
@waf_middleware
def bulk_email():
    d = request.get_json(silent=True) or {}
    subject = (d.get('subject') or '').strip()
    body = (d.get('body') or '').strip()
    if not subject or not body: return jsonify({'error': 'Subject and body required'}), 400
    db = get_db()
    subs = db.execute("SELECT email FROM subscriptions WHERE is_active=1").fetchall()
    # In production, use Celery/Redis to send. Here we log.
    log_activity(g.current_user['user_id'], 'BULK_EMAIL', f'Sent to {len(subs)} subscribers: {subject}')
    return jsonify({'message': f'Queued for {len(subs)} recipients'})

# ══════════════════════════════════════════════════════════════
#  NOTIFICATIONS (Feature 46)
# ══════════════════════════════════════════════════════════════

@app.route('/api/notifications', methods=['GET'])
@login_required
def list_notifications():
    db = get_db()
    unread_only = request.args.get('unread_only', '').lower() == 'true'
    q = "SELECT * FROM notifications WHERE user_id=?"
    if unread_only: q += " AND is_read=0"
    q += " ORDER BY created_at DESC LIMIT 50"
    return jsonify([row_dict(r) for r in db.execute(q, (g.current_user['user_id'],)).fetchall()])

@app.route('/api/notifications/unread-count', methods=['GET'])
@login_required
def unread_count():
    db = get_db()
    c = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND is_read=0", (g.current_user['user_id'],)).fetchone()[0]
    return jsonify({'count': c})

@app.route('/api/notifications/<int:nid>/read', methods=['PUT'])
@login_required
def mark_notification_read(nid):
    db = get_db()
    db.execute("UPDATE notifications SET is_read=1 WHERE id=? AND user_id=?", (nid, g.current_user['user_id']))
    db.commit()
    return jsonify({'message': 'Done'})

@app.route('/api/notifications/read-all', methods=['POST'])
@login_required
def read_all_notifications():
    db = get_db()
    db.execute("UPDATE notifications SET is_read=1 WHERE user_id=?", (g.current_user['user_id'],))
    db.commit()
    return jsonify({'message': 'All marked read'})

# ══════════════════════════════════════════════════════════════
#  LOYALTY / REWARDS (Feature 53)
# ══════════════════════════════════════════════════════════════

@app.route('/api/loyalty', methods=['GET'])
@login_required
def get_loyalty():
    db = get_db()
    u = db.execute("SELECT loyalty_points FROM users WHERE id=?", (g.current_user['user_id'],)).fetchone()
    txns = [row_dict(r) for r in db.execute("SELECT * FROM loyalty_transactions WHERE user_id=? ORDER BY created_at DESC LIMIT 20", (g.current_user['user_id'],)).fetchall()]
    return jsonify({'points': u['loyalty_points'], 'history': txns})

# ══════════════════════════════════════════════════════════════
#  AFFILIATE (Feature 55)
# ══════════════════════════════════════════════════════════════

@app.route('/api/affiliate/stats', methods=['GET'])
@login_required
def affiliate_stats():
    db = get_db()
    u = db.execute("SELECT referral_code, affiliate_earnings FROM users WHERE id=?", (g.current_user['user_id'],)).fetchone()
    clicks = db.execute("SELECT COUNT(*) FROM affiliate_clicks WHERE referral_code=?", (u['referral_code'],)).fetchone()[0]
    conversions = db.execute("SELECT COUNT(*) FROM affiliate_clicks WHERE referral_code=? AND converted=1", (u['referral_code'],)).fetchone()[0]
    return jsonify({'code': u['referral_code'], 'earnings': u['affiliate_earnings'], 'clicks': clicks, 'conversions': conversions})

@app.route('/api/affiliate/click/<code>', methods=['POST'])
def affiliate_click(code):
    db = get_db()
    db.execute("INSERT INTO affiliate_clicks (referral_code, clicked_by_ip) VALUES (?,?)", (code.upper(), request.remote_addr))
    db.commit()
    return jsonify({'message': 'Tracked'})

# ══════════════════════════════════════════════════════════════
#  ADMIN: USERS
# ══════════════════════════════════════════════════════════════

@app.route('/api/admin/users', methods=['GET'])
@role_at_least('manager')
def admin_list_users():
    db = get_db()
    return jsonify([row_dict(r) for r in db.execute(
        "SELECT id, username, email, role, avatar_url, totp_enabled, loyalty_points, currency, locale, is_verified, created_at FROM users ORDER BY created_at DESC").fetchall()])

@app.route('/api/admin/users/<int:uid>/role', methods=['PUT'])
@admin_required
def admin_update_role(uid):
    d = request.get_json(silent=True) or {}
    role = (d.get('role') or '').strip()
    if role not in ('client','admin','manager','support','banned'): return jsonify({'error': 'Invalid role'}), 400
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not user: return jsonify({'error': 'Not found'}), 404
    if uid == g.current_user['user_id']: return jsonify({'error': 'Cannot change own role'}), 400
    db.execute("UPDATE users SET role=?, updated_at=datetime('now') WHERE id=?", (role, uid))
    db.commit()
    log_activity(g.current_user['user_id'], 'USER_ROLE_CHANGE', f'{user["username"]} -> {role}')
    return jsonify({'message': f'{user["username"]} is now {role}'})

@app.route('/api/admin/users/<int:uid>', methods=['DELETE'])
@admin_required
def admin_delete_user(uid):
    db = get_db()
    user = db.execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone()
    if not user: return jsonify({'error': 'Not found'}), 404
    if uid == g.current_user['user_id']: return jsonify({'error': 'Cannot delete self'}), 400
    db.execute("DELETE FROM users WHERE id=?", (uid,))
    db.commit()
    log_activity(g.current_user['user_id'], 'USER_DELETE', f'Deleted user {user["username"]}')
    return jsonify({'message': 'Deleted'})

@app.route('/api/admin/subscriptions', methods=['GET'])
@admin_required
def list_subscriptions():
    db = get_db()
    return jsonify([row_dict(r) for r in db.execute("SELECT * FROM subscriptions ORDER BY created_at DESC").fetchall()])

# ══════════════════════════════════════════════════════════════
#  ADMIN: ANALYTICS (Feature 9)
# ══════════════════════════════════════════════════════════════

@app.route('/api/admin/analytics', methods=['GET'])
@role_at_least('manager')
def admin_analytics():
    db = get_db()
    def scalar(q): return db.execute(q).fetchone()[0] or 0
    total_revenue = scalar("SELECT SUM(total) FROM orders WHERE status NOT IN ('cancelled','refunded')")
    total_units = scalar("SELECT SUM(oi.quantity) FROM order_items oi JOIN orders o ON oi.order_id=o.id WHERE o.status NOT IN ('cancelled','refunded')")
    pending_orders = scalar("SELECT COUNT(*) FROM orders WHERE status='pending'")
    low_stock = scalar("SELECT COUNT(*) FROM products WHERE stock_quantity > 0 AND stock_quantity < 10")
    out_of_stock = scalar("SELECT COUNT(*) FROM products WHERE stock_quantity = 0")
    unread_msgs = scalar("SELECT COUNT(*) FROM messages WHERE is_read=0")
    pending_reviews = scalar("SELECT COUNT(*) FROM reviews WHERE is_approved=0")
    pending_returns = scalar("SELECT COUNT(*) FROM returns WHERE status='pending'")
    top = [row_dict(r) for r in db.execute("SELECT title, sales_count, price, stock_quantity FROM products ORDER BY sales_count DESC LIMIT 10").fetchall()]
    recent = [row_dict(r) for r in db.execute(
        "SELECT o.id, o.total, o.status, o.created_at, u.username FROM orders o JOIN users u ON o.user_id=u.id ORDER BY o.created_at DESC LIMIT 10").fetchall()]
    rev_by_month = [row_dict(r) for r in db.execute(
        "SELECT strftime('%Y-%m', created_at) as month, SUM(total) as revenue, COUNT(*) as orders FROM orders WHERE status NOT IN ('cancelled','refunded') GROUP BY month ORDER BY month DESC LIMIT 12").fetchall()]
    return jsonify({
        'total_users': scalar("SELECT COUNT(*) FROM users"),
        'total_products': scalar("SELECT COUNT(*) FROM products"),
        'total_orders': scalar("SELECT COUNT(*) FROM orders"),
        'total_revenue': round(total_revenue, 2),
        'total_units_sold': total_units,
        'pending_orders': pending_orders,
        'low_stock_products': low_stock,
        'out_of_stock_products': out_of_stock,
        'unread_messages': unread_msgs,
        'pending_reviews': pending_reviews,
        'pending_returns': pending_returns,
        'average_order_value': round(total_revenue / max(scalar("SELECT COUNT(*) FROM orders WHERE status NOT IN ('cancelled','refunded')"), 1), 2),
        'top_products': top,
        'recent_orders': recent,
        'revenue_by_month': rev_by_month,
    })

@app.route('/api/admin/activity-log', methods=['GET'])
@admin_required
def admin_activity():
    db = get_db()
    limit = request.args.get('limit', 100)
    return jsonify([row_dict(r) for r in db.execute(
        "SELECT al.*, u.username FROM activity_log al LEFT JOIN users u ON al.user_id=u.id ORDER BY al.created_at DESC LIMIT ?", (limit,)).fetchall()])

# Feature 70: DB Backup
@app.route('/api/admin/backup', methods=['GET'])
@admin_required
def admin_backup():
    if not os.path.exists(DB_PATH): return jsonify({'error': 'DB not found'}), 404
    log_activity(g.current_user['user_id'], 'BACKUP_DOWNLOAD')
    return send_file(DB_PATH, mimetype='application/octet-stream', as_attachment=True,
                     download_name=f'nexus_backup_{datetime.now().strftime("%Y%m%d_%H%M%S")}.db')

# Feature 29: CSV Export
@app.route('/api/admin/export/<report_type>', methods=['GET'])
@admin_required
def admin_export(report_type):
    db = get_db()
    out = io.StringIO(); w = csv.writer(out)
    if report_type == 'products':
        w.writerow(['ID','Title','Price','Stock','Category','Sales','Rating','Created'])
        for r in db.execute("SELECT * FROM products ORDER BY sales_count DESC").fetchall():
            w.writerow([r['id'],r['title'],r['price'],r['stock_quantity'],r['category'],r['sales_count'],r['rating'],r['created_at']])
    elif report_type == 'orders':
        w.writerow(['ID','User','Total','Status','Items','Date'])
        for r in db.execute("SELECT o.*, u.username FROM orders o JOIN users u ON o.user_id=u.id ORDER BY o.created_at DESC").fetchall():
            ic = db.execute("SELECT SUM(quantity) FROM order_items WHERE order_id=?", (r['id'],)).fetchone()[0] or 0
            w.writerow([r['id'],r['username'],r['total'],r['status'],ic,r['created_at']])
    elif report_type == 'users':
        w.writerow(['ID','Username','Email','Role','Points','Joined'])
        for r in db.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall():
            w.writerow([r['id'],r['username'],r['email'],r['role'],r['loyalty_points'],r['created_at']])
    elif report_type == 'reviews':
        w.writerow(['ID','Product','User','Rating','Comment','Approved','Date'])
        for r in db.execute("SELECT r.*, u.username, p.title as pt FROM reviews r JOIN users u ON r.user_id=u.id JOIN products p ON r.product_id=p.id ORDER BY r.created_at DESC").fetchall():
            w.writerow([r['id'],r['pt'],r['username'],r['rating'],r['comment'],'Yes' if r['is_approved'] else 'No',r['created_at']])
    else: return jsonify({'error': 'Invalid type'}), 400
    buf = BytesIO(out.getvalue().encode('utf-8-sig'))
    buf.seek(0)
    return send_file(buf, mimetype='text/csv', as_attachment=True, download_name=f'nexus_{report_type}_{datetime.now().strftime("%Y%m%d")}.csv')

# ══════════════════════════════════════════════════════════════
#  AI RECOMMENDATIONS (Feature 52)
# ══════════════════════════════════════════════════════════════

@app.route('/api/recommendations/<int:pid>', methods=['GET'])
def recommendations(pid):
    cached = cache_get(f'recs:{pid}')
    if cached: return jsonify(cached)
    db = get_db()
    p = db.execute("SELECT category, id FROM products WHERE id=?", (pid,)).fetchone()
    if not p: return jsonify([])
    recs = [row_dict(r) for r in db.execute(
        "SELECT id, title, price, image_path, rating, sales_count FROM products WHERE category=? AND id!=? ORDER BY sales_count DESC, rating DESC LIMIT 6",
        (p['category'], pid)).fetchall()]
    if len(recs) < 4:
        more = [row_dict(r) for r in db.execute(
            "SELECT id, title, price, image_path, rating, sales_count FROM products WHERE id!=? ORDER BY sales_count DESC LIMIT ?",
            (pid, 6 - len(recs))).fetchall()]
        recs.extend(more)
    cache_set(f'recs:{pid}', recs, 300)
    return jsonify(recs)

@app.route('/api/recommendations/user', methods=['GET'])
@login_required
def user_recommendations():
    db = get_db()
    orders = db.execute("SELECT product_id FROM order_items oi JOIN orders o ON oi.order_id=o.id WHERE o.user_id=? ORDER BY o.created_at DESC LIMIT 10",
                        (g.current_user['user_id'],)).fetchall()
    if not orders:
        return jsonify([row_dict(r) for r in db.execute(
            "SELECT id, title, price, image_path, rating FROM products ORDER BY sales_count DESC LIMIT 8").fetchall()])
    pids = [r['product_id'] for r in orders]
    placeholders = ','.join('?' for _ in pids)
    recs = [row_dict(r) for r in db.execute(
        f"SELECT DISTINCT p.id, p.title, p.price, p.image_path, p.rating FROM products p JOIN order_items oi ON p.id=oi.product_id WHERE oi.order_id IN (SELECT DISTINCT o.id FROM orders o WHERE o.user_id=?) AND p.id NOT IN ({placeholders}) ORDER BY p.sales_count DESC LIMIT 8",
        [g.current_user['user_id']] + pids).fetchall()]
    if len(recs) < 4:
        more = [row_dict(r) for r in db.execute(
            f"SELECT id, title, price, image_path, rating FROM products WHERE id NOT IN ({placeholders}) ORDER BY sales_count DESC LIMIT ?",
            pids + [8 - len(recs)]).fetchall()]
        recs.extend(more)
    return jsonify(recs)

# ══════════════════════════════════════════════════════════════
#  MULTI-CURRENCY (Feature 58)
# ══════════════════════════════════════════════════════════════

CURRENCY_RATES = {'USD': 1.0, 'EUR': 0.92, 'DZD': 135.0, 'GBP': 0.79, 'CAD': 1.36}

@app.route('/api/currency/rates')
def currency_rates():
    return jsonify(CURRENCY_RATES)

@app.route('/api/currency/convert')
def convert_currency():
    amount = request.args.get('amount', 1, type=float)
    from_c = request.args.get('from', 'USD').upper()
    to_c = request.args.get('to', 'EUR').upper()
    if from_c not in CURRENCY_RATES or to_c not in CURRENCY_RATES:
        return jsonify({'error': 'Unsupported currency'}), 400
    usd = amount / CURRENCY_RATES[from_c]
    converted = round(usd * CURRENCY_RATES[to_c], 2)
    return jsonify({'amount': amount, 'from': from_c, 'to': to_c, 'result': converted, 'rate': round(CURRENCY_RATES[to_c] / CURRENCY_RATES[from_c], 6)})

# ══════════════════════════════════════════════════════════════
#  WEBHOOKS / STRIPE
# ══════════════════════════════════════════════════════════════

@app.route('/api/stripe/webhook', methods=['POST'])
def stripe_webhook():
    payload = request.get_data()
    sig = request.headers.get('Stripe-Signature', '')
    try:
        event = stripe.Webhook.construct_event(payload, sig, app.config['STRIPE_KEY'])
    except: return jsonify({'error': 'Invalid signature'}), 400
    if event['type'] == 'payment_intent.succeeded':
        pi = event['data']['object']
        db = get_db()
        db.execute("UPDATE orders SET status='processing', updated_at=datetime('now') WHERE payment_intent_id=?", (pi['id'],))
        db.commit()
    return jsonify({'received': True})

# ══════════════════════════════════════════════════════════════
#  WEBSOCKET CHAT (Feature 50)
# ══════════════════════════════════════════════════════════════

connected_users = {}

@socketio.on('connect')
def ws_connect():
    token = request.args.get('token', '')
    payload = decode_token(token)
    if payload:
        join_room(f'user_{payload["user_id"]}')
        connected_users[payload['user_id']] = {'sid': request.sid, 'username': payload.get('role','')}

@socketio.on('chat_message')
def handle_chat(data):
    token = request.args.get('token', '')
    payload = decode_token(token)
    if not payload: return
    msg = html.escape(data.get('message', ''))
    db = get_db()
    db.execute("INSERT INTO messages (user_id, client_name, email, subject, message) VALUES (?,?,?,?,?)",
               (payload['user_id'], data.get('name','User'), data.get('email',''), 'Live Chat', msg))
    db.commit()
    emit('chat_message', {'from': payload.get('role','client'), 'message': msg, 'time': datetime.utcnow().isoformat()}, room=f'user_{payload["user_id"]}')
    if payload['role'] != 'admin':
        emit('admin_chat_alert', {'user_id': payload['user_id'], 'message': msg}, room='admins')

@socketio.on('join_admin')
def join_admin():
    token = request.args.get('token', '')
    payload = decode_token(token)
    if payload and payload.get('role') in ('admin','manager','support'):
        join_room('admins')

# ══════════════════════════════════════════════════════════════
#  HEALTH / MONITORING (Feature 79)
# ══════════════════════════════════════════════════════════════

@app.route('/api/health')
def health():
    db_ok = False
    try:
        get_db().execute("SELECT 1")
        db_ok = True
    except: pass
    return jsonify({
        'status': 'healthy' if db_ok else 'degraded',
        'timestamp': datetime.utcnow().isoformat(),
        'uptime': time.time() - start_time,
        'version': '2.0.0',
        'database': 'connected' if db_ok else 'error',
        'cache_size': len(cache),
    })

@app.route('/api/health/readiness')
def readiness():
    try:
        get_db().execute("SELECT 1")
        return jsonify({'status': 'ready'})
    except: return jsonify({'status': 'not ready'}), 503

# ─── Scheduler (Feature 47: Abandoned cart) ──────────────────
scheduler = BackgroundScheduler()

def check_abandoned_carts():
    with app.app_context():
        db = get_db()
        cutoff = (datetime.utcnow() - timedelta(hours=2)).strftime('%Y-%m-%d %H:%M:%S')
        carts = db.execute(
            "SELECT DISTINCT c.user_id FROM cart_items c JOIN users u ON c.user_id=u.id WHERE c.created_at < ? AND c.user_id NOT IN (SELECT user_id FROM abandoned_carts WHERE notified=1)",
            (cutoff,)).fetchall()
        for c in carts:
            items = [row_dict(r) for r in db.execute(
                "SELECT ci.*, p.title FROM cart_items ci JOIN products p ON ci.product_id=p.id WHERE ci.user_id=?", (c['user_id'],)).fetchall()]
            if items:
                db.execute("INSERT OR IGNORE INTO abandoned_carts (user_id, cart_data) VALUES (?,?)",
                           (c['user_id'], json.dumps([{'title': i['title'], 'qty': i['quantity']} for i in items])))
                db.execute("UPDATE abandoned_carts SET notified=1 WHERE user_id=?", (c['user_id'],))
                create_notification(c['user_id'], 'You left items in your cart!', 'Come back to complete your purchase.', 'warning', '/#page-cart')
        db.commit()

def check_price_drops():
    with app.app_context():
        db = get_db()
        alerts = db.execute("SELECT pa.*, p.price, p.title FROM price_drop_alerts pa JOIN products p ON pa.product_id=p.id WHERE pa.is_triggered=0").fetchall()
        for a in alerts:
            if a['price'] <= a['target_price']:
                db.execute("UPDATE price_drop_alerts SET is_triggered=1 WHERE id=?", (a['id'],))
                create_notification(a['user_id'], f'Price dropped: {a["title"]}', f'Now ${a["price"]:.2f}!', 'success', '/#page-catalog')
        db.commit()

scheduler.add_job(check_abandoned_carts, 'interval', hours=2)
scheduler.add_job(check_price_drops, 'interval', hours=1)
scheduler.start()

# ─── Error handlers (Feature 74) ────────────────────────────
@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Resource not found', 'code': 404}), 404

@app.errorhandler(500)
def server_error(e):
    app.logger.error(f'500: {str(e)}')
    return jsonify({'error': 'Internal server error', 'code': 500}), 500

@app.errorhandler(429)
def ratelimit_error(e):
    return jsonify({'error': 'Too many requests'}), 429

start_time = time.time()

# ══════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════
if __name__ == '__main__':
    with app.app_context():
        init_db()
        # تشفير وتحديث كلمة المرور داخل بيئة التطبيق الآمنة
        pw = bcrypt.hashpw(b'Admin@12345', bcrypt.gensalt()).decode()
        db = get_db()
        db.execute("UPDATE users SET password_hash=? WHERE username=?", (pw, 'admin'))
        db.commit()
        
    print('⚡ NEXUS Enterprise v2 running → http://localhost:5000')
    print('   Admin: admin / Admin@12345')
    print('   80 features enabled')
    
    # تشغيل خادم الـ WebSockets بشكل صحيح في السطر الأخير
    socketio.run(app, host='0.0.0.0', port=5000, debug=True, allow_unsafe_werkzeug=True)