from pathlib import Path
import os, sqlite3, secrets, time, hashlib, hmac, re, ssl, datetime, webbrowser, threading
from flask import Flask, request, redirect, render_template, g, abort, send_from_directory, make_response
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import ipaddress
PHOTOS={1: '/static/images/material-1.jpg', 2: '/static/images/material-2.jpg', 3: '/static/images/material-3.jpg', 4: '/static/images/material-4.jpg', 5: '/static/images/material-5.jpg', 6: '/static/images/material-6.jpg', 7: '/static/images/material-7.jpg', 8: '/static/images/material-8.jpg', 9: '/static/images/material-9.jpg', 10: '/static/images/material-10.jpg'}
ROOT=Path(__file__).resolve().parent
DATA=ROOT/'data'; DATA.mkdir(exist_ok=True)
app=Flask(__name__); app.config.update(MAX_CONTENT_LENGTH=65536)
def db():
    if 'db' not in g:
        g.db=sqlite3.connect(DATA/'site.db'); g.db.row_factory=sqlite3.Row; g.db.execute('PRAGMA foreign_keys=ON')
    return g.db
@app.context_processor
def demo_access():
    # Only show explicitly enabled, dedicated non-admin demonstration credentials.
    p=os.environ.get('STROYKUB_DEMO_PASSWORD','')
    if not p: return {}
    u=db().execute('SELECT * FROM users WHERE login=? AND role_id=1',('student',)).fetchone()
    if u and hmac.compare_digest(password(p,u['password_hash'].split(':')[0]),u['password_hash']):
        return dict(demo_login='student',demo_password=p)
    return {}
@app.teardown_appcontext
def close(e):
    if 'db' in g: g.db.close()
def key():
    p=DATA/'aes.key'
    if not p.exists(): p.write_bytes(secrets.token_bytes(32)); os.chmod(p,0o600)
    return p.read_bytes()
def encrypt(s):
    n=secrets.token_bytes(12); return n+AESGCM(key()).encrypt(n,s.encode(),None)
def password(p,salt=None):
    salt=salt or secrets.token_hex(16)
    return salt+':'+hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(salt),600000).hex()
def init():
    with app.app_context():
        d=db(); d.executescript((ROOT/'schema.sql').read_text(encoding='utf-8')); d.executescript((ROOT/'seed.sql').read_text(encoding='utf-8'))
        for login,role in [('student',1),('admin',2)]:
            if not d.execute('SELECT 1 FROM users WHERE login=?',(login,)).fetchone():
                p=(os.environ.get('STROYKUB_DEMO_PASSWORD') if login=='student' else None) or 'SkA9'+secrets.token_hex(8);  d.execute('INSERT INTO users(login,password_hash,role_id,email_cipher) VALUES(?,?,?,?)',(login,password(p),role,encrypt(login+'@example.com'))); print('Первичный вход:',login,p,flush=True)
        d.commit()
@app.before_request
def session():
    if request.endpoint=='static': return
    d=db(); now=int(time.time()); token=request.cookies.get('sid',''); row=d.execute('SELECT * FROM sessions WHERE token=? AND touched>?',(token,now-1800)).fetchone()
    if not row:
        token=secrets.token_urlsafe(32); d.execute('INSERT INTO sessions VALUES(?,NULL,?,?)',(token,secrets.token_urlsafe(32),now)); row=d.execute('SELECT * FROM sessions WHERE token=?',(token,)).fetchone()
    g.token=token; g.csrf=row['csrf']; g.user=d.execute('SELECT * FROM users WHERE id=?',(row['user_id'],)).fetchone(); d.execute('UPDATE sessions SET touched=? WHERE token=?',(now,token)); d.commit()
    if request.method=='POST' and not hmac.compare_digest(request.form.get('csrf',''),g.csrf): abort(403)
    if request.endpoint in ('details','archive','download','material','logout') and not g.user: return redirect('/')
@app.after_request
def headers(r):
    if hasattr(g,'token'): r.set_cookie('sid',g.token,secure=True,httponly=True,samesite='Strict')
    r.headers['Content-Security-Policy']="default-src 'self'; style-src 'self'; img-src 'self' data: https://commons.wikimedia.org https://upload.wikimedia.org; script-src 'self'; frame-ancestors 'none'; form-action 'self'"
    r.headers['X-Content-Type-Options']='nosniff'; r.headers['Cache-Control']='no-store'; return r
@app.route('/',methods=['GET','POST'])
def home():
    error=''
    if request.method=='POST':
        login=request.form.get('login','').strip().lower()[:80]; p=request.form.get('password',''); d=db(); now=int(time.time()); a=d.execute('SELECT * FROM attempts WHERE login=?',(login,)).fetchone()
        if a and a['until']>now: error='Вход временно заблокирован.'
        else:
            u=d.execute('SELECT * FROM users WHERE login=?',(login,)).fetchone()
            if u and len(p)<=128 and hmac.compare_digest(password(p,u['password_hash'].split(':')[0]),u['password_hash']):
                d.execute('DELETE FROM sessions WHERE token=?',(g.token,)); g.token=secrets.token_urlsafe(32); d.execute('INSERT INTO sessions VALUES(?,?,?,?)',(g.token,u['id'],secrets.token_urlsafe(32),now)); d.execute('DELETE FROM attempts WHERE login=?',(login,)); d.commit(); return redirect('/')
            n=(a['count'] if a and not a['until'] else 0)+1; d.execute('INSERT OR REPLACE INTO attempts VALUES(?,?,?)',(login,n,now+300 if n>=5 else 0)); d.commit(); error='Неверный логин или пароль.'
    q=request.args.get('q',''); cat=request.args.get('cat','')
    table_rows=db().execute('SELECT m.*,c.name category FROM materials m JOIN categories c ON c.id=m.category_id WHERE m.name LIKE ? AND (?="" OR c.id=?) ORDER BY m.name',('%'+q+'%',cat,cat)).fetchall()
    return render_template('home.html',error=error,q=q,cat=cat,table_rows=table_rows, rows=db().execute('SELECT m.*, c.name category FROM materials m JOIN categories c ON c.id=m.category_id ORDER BY m.id').fetchall(), cats=db().execute('SELECT * FROM categories').fetchall(), photos=PHOTOS)
@app.post('/logout')
def logout():
    db().execute('DELETE FROM sessions WHERE token=?',(g.token,)); db().commit(); return redirect('/')
@app.get('/description')
def details():
    q=request.args.get('q',''); cat=request.args.get('cat',''); d=db(); rows=d.execute('SELECT m.*,c.name category FROM materials m JOIN categories c ON c.id=m.category_id WHERE m.name LIKE ? AND (?="" OR c.id=?) ORDER BY m.name',('%'+q+'%',cat,cat)).fetchall(); reports=d.execute('SELECT c.name,COUNT(m.id) count,ROUND(AVG(m.price),2) avg,MAX(m.price) max FROM categories c LEFT JOIN materials m ON c.id=m.category_id GROUP BY c.id').fetchall(); return render_template('details.html',rows=rows,cats=d.execute('SELECT * FROM categories').fetchall(),reports=reports,q=q,cat=cat)
@app.post('/material')
def material():
    if g.user['role_id']!=2: abort(403)
    d=db(); f=request.form
    try:
        action=f['action']; i=int(f.get('id') or '0') if action!='add' else 0
        if action=='delete': d.execute('DELETE FROM materials WHERE id=?',(i,))
        elif action in ('add','edit'):
            name=f['name'].strip(); price=int(f['price']); cat=int(f['category']); unit=f['unit'].strip(); desc=f['description'].strip()
            if not name or len(name)>150 or not unit or len(unit)>30 or not 0<=price<=100000000 or len(desc)>2000: raise ValueError()
            vals=(name,cat,price,unit,desc)
            if action=='add': d.execute('INSERT INTO materials(name,category_id,price,unit,description) VALUES(?,?,?,?,?)',vals)
            else: d.execute('UPDATE materials SET name=?,category_id=?,price=?,unit=?,description=? WHERE id=?',vals+(i,))
        else: raise ValueError()
        d.commit()
    except (ValueError,KeyError,sqlite3.IntegrityError): d.rollback(); abort(400)
    return redirect('/#shop')
@app.get('/archive')
def archive():
    descriptions={'uml-01.png': 'Диаграмма вариантов использования', 'uml-05.png': 'Диаграмма деятельности', 'uml-02.png': 'Диаграмма классов', 'uml-03.png': 'Диаграмма объектов', 'uml-04.png': 'Диаграмма последовательности', 'uml-06.png': 'Диаграмма состояний', 'uml-10.png': 'Диаграмма коммуникации', 'uml-12.png': 'Диаграмма обзора взаимодействия', 'uml-13.png': 'Временная диаграмма', 'uml-07.png': 'Диаграмма компонентов', 'uml-08.png': 'Диаграмма развёртывания', 'uml-09.png': 'Диаграмма пакетов', 'uml-11.png': 'Диаграмма составной структуры', 'process-flow.png': 'Упрощённая схема процесса', 'er.png': 'Связи таблиц', 'navigation.png': 'Навигация', 'schema.sql': 'Создание базы', 'seed.sql': 'Наполнение базы', 'tests.md': 'Протокол тестирования', 'technical-description.md': 'Техническое описание', 'user-guide.md': 'Руководство пользователя', 'admin-guide.md': 'Руководство администратора', 'architecture.svg': 'Архитектура', 'app.py': 'Серверный код', 'run_tests.py': 'Автоматизированные тесты'}
    groups={k:[] for k in ('Графические файлы','Текстовые файлы','Документация','Исходный код','Тестирование')}
    for p in sorted((ROOT/'archive').iterdir()):
        if not p.is_file(): continue
        ext=p.suffix.lower()
        group='Тестирование' if p.name in ('tests.md','run_tests.py') else 'Графические файлы' if ext in ('.png','.svg','.jpg') else 'Текстовые файлы' if ext=='.sql' else 'Исходный код' if ext in ('.py','.zip','.js','.html','.css') else 'Документация'
        groups[group].append((p.name,ext,p.stat().st_size,datetime.datetime.fromtimestamp(p.stat().st_mtime).strftime('%d.%m.%Y %H:%M'),descriptions.get(p.name,p.stem)))
    return render_template('archive.html',groups=groups)
@app.get('/file/<name>')
def download(name): return send_from_directory(ROOT/'archive',name,as_attachment=request.args.get('download')=='1')
def certificate():
    cert=DATA/'cert.pem'; private=DATA/'tls.key'
    if not cert.exists() or not private.exists():
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048); n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')]); now=datetime.datetime.now(datetime.timezone.utc); c=x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now+datetime.timedelta(days=365)).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'),x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),False).sign(k,hashes.SHA256()); cert.write_bytes(c.public_bytes(serialization.Encoding.PEM)); private.write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())); os.chmod(private,0o600)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version=ssl.TLSVersion.TLSv1_2; ctx.load_cert_chain(cert,private); return ctx
if __name__=='__main__':
    init(); threading.Timer(1.5,lambda:webbrowser.open('https://localhost:8443')).start(); app.run(host='127.0.0.1',port=8443,ssl_context=certificate(),debug=False)
