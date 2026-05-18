"""Feature 42: Unit & Integration tests for NEXUS API."""
import os, sys, json, pytest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from app import app, init_db, DB_PATH

@pytest.fixture
def client():
    app.config['TESTING'] = True
    app.config['RATE_LIMIT'] = 10000
    if os.path.exists(DB_PATH): os.remove(DB_PATH)
    with app.app_context():  # إضافة السياق الحامي للاختبارات هنا
        init_db()
    with app.test_client() as c:
        yield c

def test_health(client):
    r = client.get('/api/health')
    assert r.status_code == 200
    assert b'healthy' in r.data

def test_register(client):
    r = client.post('/api/auth/register', json={'username':'testuser','email':'test@test.com','password':'Test1234'})
    assert r.status_code == 201
    d = r.get_json()
    assert 'token' in d

def test_register_weak_password(client):
    r = client.post('/api/auth/register', json={'username':'weak','email':'w@t.com','password':'123'})
    assert r.status_code == 400

def test_login(client):
    client.post('/api/auth/register', json={'username':'logintest','email':'log@test.com','password':'Test1234'})
    r = client.post('/api/auth/login', json={'username':'logintest','password':'Test1234'})
    assert r.status_code == 200
    assert 'token' in r.get_json()

def test_login_invalid(client):
    r = client.post('/api/auth/login', json={'username':'nope','password':'nope'})
    assert r.status_code == 401

def test_forgot_password(client):
    client.post('/api/auth/register', json={'username':'forgot','email':'for@test.com','password':'Test1234'})
    r = client.post('/api/auth/forgot-password', json={'email':'for@test.com'})
    assert r.status_code == 200

def test_products_list(client):
    r = client.get('/api/products')
    assert r.status_code == 200
    assert isinstance(r.get_json(), list)

def test_products_get(client):
    r = client.get('/api/products/1')
    assert r.status_code == 200
    assert 'title' in r.get_json()

def test_cart_requires_auth(client):
    r = client.get('/api/cart')
    assert r.status_code == 401

def test_admin_required(client):
    r = client.post('/api/products', json={'title':'test'})
    assert r.status_code == 401

def test_contact_no_name(client):
    r = client.post('/api/contact', json={'email':'a@b.com','message':'hi'})
    assert r.status_code == 400

def test_rate_limit(client):
    # نقوم بخفض السقف العام مباشرة على مستوى الـ config لضمان الفحص
    app.config['RATE_LIMIT'] = 5
    
    # نقوم بتصفير مخزن الـ Rate Limiter مؤقتاً لضمان عدم تأثره بالطلبات السابقة
    from app import rate_store
    rate_store.clear()
    
    # نرسل 5 طلبات سريعة تستهلك كامل الحصيلة المسموحة في هذه الدقيقة
    for _ in range(5):
        client.get('/api/health')
        
    # الطلب السادس الحاسم في نفس الدقيقة يجب أن يصطدم بجدار الحماية فوراً
    r = client.get('/api/health')
    
    # نعيد الإعدادات للوضع الآمن المرتفع لحماية بقية أجزاء المنصة
    app.config['RATE_LIMIT'] = 10000
    
    # نتحقق من أن الرد كان حظراً صارماً بكود 429
    assert r.status_code == 429

def test_invalid_email(client):
    r = client.post('/api/auth/register', json={'username':'bad','email':'notanemail','password':'Test1234'})
    assert r.status_code == 400

def test_duplicate_username(client):
    client.post('/api/auth/register', json={'username':'dup','email':'dup1@t.com','password':'Test1234'})
    r = client.post('/api/auth/register', json={'username':'dup','email':'dup2@t.com','password':'Test1234'})
    assert r.status_code == 409

def test_waf_block(client):
    r = client.post('/api/contact', json={'name':'<script>alert(1)</script>','email':'a@b.com','message':'test'})
    assert r.status_code == 400
