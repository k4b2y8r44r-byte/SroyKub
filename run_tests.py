"""Run on a machine with requirements installed. Isolated temporary DB; never touches production."""
import tempfile, re, unittest, os
from pathlib import Path
import app as m
class SiteTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.tmp=tempfile.TemporaryDirectory(); m.DATA=Path(cls.tmp.name); m.init()
  with m.app.app_context():
   for login in ('student','admin'): m.db().execute('UPDATE users SET password_hash=? WHERE login=?',(m.password('TestOnly9!'),login))
   m.db().commit()
 @classmethod
 def tearDownClass(cls): cls.tmp.cleanup()
 def setUp(self): self.c=m.app.test_client()
 def get(self,path='/'): return self.c.get(path,base_url='https://localhost')
 def post(self,path,**data): return self.c.post(path,data=data,base_url='https://localhost')
 def csrf(self): return re.search(r'name="csrf" value="([^"]+)"',self.get().get_data(as_text=True))[1]
 def login(self,login='student'): self.assertEqual(self.post('/',csrf=self.csrf(),login=login,password='TestOnly9!').status_code,302)
 def test_home(self): self.assertEqual(self.get().status_code,200)
 def test_protected(self):
  for path in ['/archive','/description','/file/schema.sql']: self.assertEqual(self.get(path).status_code,302)
 def test_login(self):
  self.login(); self.assertEqual(self.get('/description').status_code,200); self.assertEqual(self.get('/archive').status_code,200)
 def test_bad_password(self): self.assertIn('Неверный логин',self.post('/',csrf=self.csrf(),login='student',password='wrong').get_data(as_text=True))
 def test_csrf(self): self.assertEqual(self.post('/').status_code,403)
 def test_role(self): self.login(); self.assertEqual(self.post('/material',csrf=self.csrf(),action='delete',id=1).status_code,403)
 def test_logout(self): self.login(); self.assertEqual(self.post('/logout',csrf=self.csrf()).status_code,302); self.assertEqual(self.get('/archive').status_code,302)
 def test_files(self):
  self.login()
  for i in range(1,14):
   with self.get(f'/file/uml-{i:02}.png') as response: self.assertEqual(response.status_code,200)
 def test_photos(self):
  for i in range(1,11):
   with self.get(f'/static/images/material-{i}.jpg') as response: self.assertEqual(response.status_code,200)
 def test_crud(self):
  self.login('admin'); data=dict(csrf=self.csrf(),name='Test material',category=1,price=10,unit='шт',description='test')
  self.assertEqual(self.post('/material',action='add',**data).status_code,302)
  with m.app.app_context(): i=m.db().execute('SELECT id FROM materials WHERE name=?',('Test material',)).fetchone()[0]
  self.assertEqual(self.post('/material',action='edit',id=i,**dict(data,price=20)).status_code,302)
  with m.app.app_context(): self.assertEqual(m.db().execute('SELECT price FROM materials WHERE id=?',(i,)).fetchone()[0],20)
  self.assertEqual(self.post('/material',action='delete',id=i,csrf=data['csrf']).status_code,302)
  self.assertEqual(self.post('/material',action='add',**dict(data,price=-1)).status_code,400)
 def test_injection(self):
  self.assertEqual(self.get('/?q=%27%20OR%201%3D1--').status_code,200)
  with m.app.app_context(): self.assertEqual(m.db().execute('SELECT COUNT(*) FROM materials').fetchone()[0],10)
 def test_headers(self):
  r=self.get(); self.assertIn('HttpOnly',r.headers['Set-Cookie']); self.assertIn('Secure',r.headers['Set-Cookie']); self.assertIn('SameSite=Strict',r.headers['Set-Cookie']); self.assertIn('Content-Security-Policy',r.headers)
if __name__=='__main__': unittest.main(verbosity=2)
