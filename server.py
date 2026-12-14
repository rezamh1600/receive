"""Independent Academy pilot. Python 3.11+, standard library only."""
import os, sys, time, json, sqlite3, hashlib, hmac, secrets, base64, struct, getpass, shutil, tarfile, re, mimetypes, html, urllib.parse, contextlib
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from datetime import datetime, timezone
ROOT=Path(__file__).resolve().parent
DATA=Path(os.environ.get('ACADEMY_DATA',str(ROOT/'data'))).resolve(); MEDIA=DATA/'media'; DB=DATA/'academy.sqlite3'
SECURE=os.environ.get('ACADEMY_HTTPS')=='1'; ORIGIN=os.environ.get('ACADEMY_ORIGIN','http://127.0.0.1:8080').rstrip('/')
MAXJSON=8*1024*1024
KEY=re.compile(r'^[a-zA-Z0-9_-]{1,100}$')
def stamp(t=None):return datetime.fromtimestamp(t or time.time(),timezone.utc).isoformat()
def dump(x):return json.dumps(x,ensure_ascii=False,separators=(',',':'))
def hashpw(p):
 s=secrets.token_hex(16);return s+':'+hashlib.scrypt(p.encode(),salt=bytes.fromhex(s),n=32768,r=8,p=1,maxmem=64*1024*1024).hex()
def checkpw(p,h):
 try:
  s,d=h.split(':');return hmac.compare_digest(d,hashlib.scrypt(p.encode(),salt=bytes.fromhex(s),n=32768,r=8,p=1,maxmem=64*1024*1024).hex())
 except (ValueError,AttributeError):return False
DUMMY=hashpw(secrets.token_hex(16))
def validpw(p):return isinstance(p,str) and 12<=len(p)<=128
def thash(t):return hashlib.sha256(t.encode()).hexdigest()
def totp(secret,step):
 b=base64.b32decode(secret+'='*((8-len(secret)%8)%8));d=hmac.new(b,struct.pack('>Q',step),hashlib.sha1).digest();o=d[-1]&15;return str((int.from_bytes(d[o:o+4],'big')&0x7fffffff)%1000000).zfill(6)
def verifyotp(s,code,last):
 t=int(time.time())//30
 return next((i for i in (t,t-1,t+1) if i>last and hmac.compare_digest(totp(s,i),str(code))),None)
@contextlib.contextmanager
def conn(write=False):
 c=sqlite3.connect(DB,timeout=20);c.row_factory=sqlite3.Row;c.execute('PRAGMA foreign_keys=ON');c.execute('PRAGMA busy_timeout=20000')
 try:
  if write:c.execute('BEGIN IMMEDIATE')
  yield c;c.commit()
 except: c.rollback();raise
 finally:c.close()
def init():
 DATA.mkdir(mode=0o700,parents=True,exist_ok=True);MEDIA.mkdir(mode=0o700,exist_ok=True)
 with conn() as c:
  c.execute('PRAGMA journal_mode=WAL');c.executescript('''CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,username TEXT UNIQUE COLLATE NOCASE,name TEXT NOT NULL,code TEXT UNIQUE NOT NULL,store TEXT NOT NULL,role TEXT CHECK(role IN ('owner','admin','employee')),password TEXT NOT NULL,active INTEGER DEFAULT 1,temporary INTEGER DEFAULT 1,otp TEXT,otp_last INTEGER DEFAULT -1);CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,uid TEXT REFERENCES users(id),csrf TEXT,created INTEGER,last INTEGER,ended INTEGER,active INTEGER DEFAULT 0);CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY CHECK(id=1),data TEXT);CREATE TABLE IF NOT EXISTS attempts(k TEXT,t INTEGER);CREATE INDEX IF NOT EXISTS attempt_idx ON attempts(k,t);CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,uid TEXT,event TEXT,t INTEGER);CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY,kind TEXT,size INTEGER,name TEXT);''')
  c.execute('INSERT OR IGNORE INTO state VALUES(1,?)',((ROOT/'seed.json').read_text(),))
 os.chmod(DB,0o600)
def audit(c,uid,event):c.execute('INSERT INTO audit(uid,event,t) VALUES(?,?,?)',(uid,event,int(time.time())))
def state(c):return json.loads(c.execute('SELECT data FROM state WHERE id=1').fetchone()[0])
def setstate(c,s):c.execute('UPDATE state SET data=? WHERE id=1',(dump(s),))
def admin(u):return u['role'] in ('owner','admin')
def eligible(course,uid):return not course.get('assigned') or uid in course['assigned']
def public(u):return dict(id=u['id'],username=u['username'],name=u['name'],code=u['code'],store=u['store'],role='admin' if admin(u) else 'employee',active=bool(u['active']),temporary=bool(u['temporary']),credential=True)
def snapshot(c,u):
 s=state(c);uid=u['id'];allusers=c.execute('SELECT * FROM users').fetchall();s['users']=[public(x) for x in allusers if admin(u) or x['id']==uid];s['sessions']=[dict(id=x['id'][:16],user=x['uid'],start=stamp(x['created']),end=stamp(x['ended']) if x['ended'] else None,active=x['active']) for x in c.execute('SELECT * FROM sessions ORDER BY created') if admin(u) or x['uid']==uid]
 if not admin(u):
  s['courses']=[x for x in s['courses'] if eligible(x,uid)];s['notifications']=[{**x,'recipients':[uid]} for x in s['notifications'] if uid in x['recipients']];s['reads']={k:v for k,v in s['reads'].items() if k.endswith('|'+uid)};s['progress']={k:v for k,v in s['progress'].items() if k.endswith('|'+uid)};s['evaluations']=[];s['feedback']=[x for x in s['feedback'] if x['user']==uid];s['quizResults']=[x for x in s['quizResults'] if x['user']==uid];s['tickets']=[];s['simResults']=[]
 return s
class Err(Exception):
 def __init__(self,msg,status=400):self.msg=msg;self.status=status
class Handler(BaseHTTPRequestHandler):
 protocol_version='HTTP/1.1'
 def log_message(self,*a):pass
 def respond(self,data,typ='application/json; charset=utf-8',status=200,headers=None):
  if isinstance(data,(dict,list)):data=dump(data).encode()
  if isinstance(data,str):data=data.encode()
  self.send_response(status);self.send_header('Content-Type',typ);self.send_header('Content-Length',str(len(data)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Referrer-Policy','same-origin');self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; media-src 'self' blob: https:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
  if SECURE:self.send_header('Strict-Transport-Security','max-age=31536000')
  for k,v in (headers or {}).items():self.send_header(k,v)
  self.end_headers();self.wfile.write(data)
 def redirect(self,where='/',cookie=None):self.respond('',status=303,headers={'Location':where,**({'Set-Cookie':cookie} if cookie else {})})
 def cookie(self,t,age=28800):return f'academy_session={t}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}'+('; Secure' if SECURE else '')
 def auth(self,c,touch=True):
  try:raw=SimpleCookie(self.headers.get('Cookie',''))['academy_session'].value
  except (KeyError,ValueError):raise Err('ورود لازم است',401)
  s=c.execute('SELECT * FROM sessions WHERE id=?',(thash(raw),)).fetchone();t=int(time.time())
  if not s or s['ended'] or t-s['last']>1800 or t-s['created']>28800:raise Err('نشست منقضی است',401)
  u=c.execute('SELECT * FROM users WHERE id=?',(s['uid'],)).fetchone()
  if not u or not u['active']:raise Err('حساب غیرفعال است',401)
  if touch:c.execute('UPDATE sessions SET last=?,active=active+? WHERE id=?',(t,min(60,max(0,t-s['last'])),s['id']))
  return u,s
 def csrf(self,s):
  if not hmac.compare_digest(self.headers.get('X-CSRF',''),s['csrf']):raise Err('درخواست نامعتبر',403)
 def readjson(self):
  n=int(self.headers.get('Content-Length','0'))
  if not 0<n<=MAXJSON:raise Err('حجم درخواست نامعتبر',413)
  try:return json.loads(self.rfile.read(n))
  except:raise Err('درخواست نامعتبر')
 def page(self,title,body):
  self.respond(f'''<!doctype html><html lang="fa" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title><style>body{{margin:0;background:#f1f5f3;color:#18352c;font:17px 'B Nazanin',Tahoma,sans-serif}}main{{max-width:440px;margin:8vh auto;background:white;padding:30px;border-radius:20px;box-shadow:0 8px 30px #143b2820}}h1{{color:#16694f}}label{{display:block;margin-top:16px}}input,button{{box-sizing:border-box;width:100%;font:inherit;min-height:48px;padding:10px;border-radius:10px;border:1px solid #aacaba}}button{{background:#16694f;color:white;margin-top:18px}}a{{color:#16694f}}p{{line-height:1.8}}@media(max-width:500px){{main{{margin:24px 12px;padding:20px}}}}</style><main><h1>آکادمی دریافت کالا</h1><h2>{title}</h2>{body}</main></html>''','text/html; charset=utf-8')
 def loginpage(self,msg=''):
  self.page('ورود امن',f'<p>{html.escape(msg)}</p><form method="post" action="/login"><label>نام کاربری<input name="username" autocomplete="username" required maxlength="128"></label><label>رمز عبور<input name="password" type="password" autocomplete="current-password" required maxlength="128"></label><button>ورود</button></form><p>ثبت‌نام عمومی غیرفعال است.</p>')
 def formdata(self):
  n=int(self.headers.get('Content-Length','0'))
  if not 0<n<=16384:raise Err('درخواست نامعتبر')
  return {k:v[0] for k,v in urllib.parse.parse_qs(self.rfile.read(n).decode(),max_num_fields=20).items()}
 def do_GET(self):
  try:self.get()
  except Err as e:
   if e.status==401 and not self.path.startswith('/api/'):self.redirect('/login')
   else:self.respond({'error':e.msg},status=e.status)
  except Exception as e: print(type(e).__name__,str(e),file=sys.stderr);self.respond({'error':'خطای داخلی'},status=500)
 def get(self):
  p=urllib.parse.urlsplit(self.path).path
  if p=='/login':return self.loginpage()
  if p in ('/manifest.json','/sw.js','/icon-192.png','/icon-512.png'):
   return self.respond((ROOT/p[1:]).read_bytes(),mimetypes.guess_type(p)[0] or 'application/octet-stream')
  with conn(True) as c:
   u,s=self.auth(c,touch=p!='/api/bootstrap')
   if p=='/password':return self.page('تغییر رمز عبور',f'<p>رمز جدید حداقل ۱۲ نویسه باشد.</p><form method="post" action="/password"><input type="hidden" name="csrf" value="{s["csrf"]}"><label>رمز فعلی<input name="old" type="password" required></label><label>رمز جدید<input name="new" type="password" required minlength="12"></label><label>تکرار رمز<input name="confirm" type="password" required></label><button>ثبت و ورود مجدد</button></form>')
   if u['temporary']:return self.redirect('/password') if not p.startswith('/api/') else self.respond({'error':'ابتدا رمز را تغییر دهید'},status=403)
   if p=='/':return self.respond((ROOT/'index.html').read_bytes(),'text/html; charset=utf-8')
   if p=='/app.js':return self.respond((ROOT/'app.js').read_bytes(),'application/javascript; charset=utf-8')
   if p=='/api/bootstrap':return self.respond({'user':u['id'],'csrf':s['csrf'],'state':snapshot(c,u)})
   if p=='/api/backup':
    if u['role']!='owner':raise Err('فقط مدیر اصلی',403)
    # UI export deliberately excludes credentials; complete backup via CLI.
    data=snapshot(c,u);return self.respond(data,headers={'Content-Disposition':'attachment; filename=academy-data.json'})
   if p.startswith('/api/media/'):
    k=p.rsplit('/',1)[1]
    if not KEY.fullmatch(k):raise Err('فایل نامعتبر',404)
    f=c.execute('SELECT * FROM files WHERE id=?',(k,)).fetchone();st=state(c)
    if not f or not (admin(u) or any(eligible(x,u['id']) and (k in [x.get('mediaVideo'),x.get('mediaImage')] or any(a.get('key')==k for a in x.get('attachments',[]))) for x in st['courses'])):raise Err('فایل در دسترس نیست',404)
    path=MEDIA/k;kind=f['kind'];size=f['size']
   else:raise Err('صفحه یافت نشد',404)
  # stream outside DB transaction; support browser range requests
  start,end=0,size-1;status=200;rg=self.headers.get('Range','')
  if rg:
   m=re.fullmatch(r'bytes=(\d*)-(\d*)',rg)
   if not m or not any(m.groups()):raise Err('Range نامعتبر',416)
   if m[1]:start=int(m[1]);end=min(size-1,int(m[2])) if m[2] else size-1
   else:start=max(0,size-int(m[2]))
   if start>end or start>=size:raise Err('Range نامعتبر',416)
   status=206
  self.send_response(status);self.send_header('Content-Type',kind);self.send_header('Content-Length',str(end-start+1));self.send_header('Accept-Ranges','bytes');self.send_header('Cache-Control','private, no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Content-Security-Policy',"default-src 'none'; sandbox");
  if status==206:self.send_header('Content-Range',f'bytes {start}-{end}/{size}')
  if not (kind.startswith(('video/','image/')) or kind=='application/pdf' and 'inline=1' in self.path):self.send_header('Content-Disposition','attachment')
  self.end_headers()
  with path.open('rb') as f:
   f.seek(start);left=end-start+1
   while left:
    b=f.read(min(left,65536));self.wfile.write(b);left-=len(b)
 def do_POST(self):
  try:self.post()
  except Err as e:self.close_connection=True;self.respond({'error':e.msg},status=e.status)
  except (ValueError,KeyError,TypeError,sqlite3.IntegrityError):self.respond({'error':'اطلاعات نامعتبر یا تکراری'},status=400)
  except Exception as e:print(type(e).__name__,str(e),file=sys.stderr);self.respond({'error':'خطای داخلی'},status=500)
 def post(self):
  p=urllib.parse.urlsplit(self.path).path;t=int(time.time())
  if self.headers.get('Sec-Fetch-Site')=='cross-site' or self.headers.get('Origin') and self.headers['Origin']!=ORIGIN:raise Err('درخواست نامعتبر',403)
  if p=='/login':
   d=self.formdata();name=d.get('username','').strip()[:128];pw=d.get('password','')[:129]
   with conn(True) as c:
    keys=['u:'+name.lower(),'ip:'+self.client_address[0]];c.execute('DELETE FROM attempts WHERE t<?',(t-900,));counts=[c.execute('SELECT count(*) FROM attempts WHERE k=?',(k,)).fetchone()[0] for k in keys]
    if counts[0]>=5 or counts[1]>=30:return self.loginpage('تلاش بیش از حد؛ ۱۵ دقیقه بعد امتحان کنید.')
    c.executemany('INSERT INTO attempts VALUES(?,?)',[(k,t) for k in keys]);u=c.execute('SELECT * FROM users WHERE username=?',(name,)).fetchone();ok=checkpw(pw,u['password'] if u else DUMMY)
    if not u or not u['active'] or not ok:audit(c,name,'login_failed');return self.loginpage('اطلاعات ورود نادرست است.')
    raw=secrets.token_urlsafe(32);c.execute('INSERT INTO sessions VALUES(?,?,?,?,?,NULL,0)',(thash(raw),u['id'],secrets.token_urlsafe(32),t,t));audit(c,u['id'],'login');c.execute('DELETE FROM attempts WHERE k=?',(keys[0],));return self.redirect('/password' if u['temporary'] else '/',self.cookie(raw))
  if p=='/password':
   d=self.formdata()
   with conn(True) as c:
    u,s=self.auth(c)
    if not hmac.compare_digest(d.get('csrf',''),s['csrf']) or not checkpw(d.get('old','')[:129],u['password']) or not validpw(d.get('new')) or d['new']!=d.get('confirm'):raise Err('رمز یا درخواست نامعتبر',403)
    c.execute('UPDATE users SET password=?,temporary=0 WHERE id=?',(hashpw(d['new']),u['id']));c.execute('UPDATE sessions SET ended=? WHERE uid=? AND ended IS NULL',(t,u['id']));audit(c,u['id'],'password_changed');return self.redirect('/login',self.cookie('',0))
  if p.startswith('/api/media/'):
   k=p.rsplit('/',1)[1]
   with conn(True) as c:
    u,s=self.auth(c);self.csrf(s)
    if not admin(u) or u['temporary'] or not KEY.fullmatch(k):raise Err('دسترسی غیرمجاز',403)
   kind=self.headers.get('Content-Type','application/octet-stream');allowed={'image/jpeg':10,'image/png':10,'image/webp':10,'video/mp4':200,'video/webm':200,'video/quicktime':200,'application/pdf':30,'application/vnd.ms-excel':30,'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet':30,'application/msword':30,'application/vnd.openxmlformats-officedocument.wordprocessingml.document':30,'text/csv':30,'application/octet-stream':30}
   n=int(self.headers.get('Content-Length','0'))
   if kind not in allowed or not 0<n<=allowed[kind]*1024*1024:raise Err('نوع یا حجم فایل نامعتبر',413)
   tmp=MEDIA/(k+'.part-'+secrets.token_hex(6));left=n
   try:
    with tmp.open('xb') as f:
     while left:
      b=self.rfile.read(min(left,65536))
      if not b:raise Err('بارگذاری ناقص')
      f.write(b);left-=len(b)
    with conn(True) as c:
     u,s=self.auth(c);self.csrf(s)
     if not admin(u) or c.execute('SELECT 1 FROM files WHERE id=?',(k,)).fetchone():raise Err('دسترسی غیرمجاز یا فایل تکراری',403)
     tmp.rename(MEDIA/k);c.execute('INSERT INTO files VALUES(?,?,?,?)',(k,kind,n,k));audit(c,u['id'],'upload:'+k)
   finally:tmp.unlink(missing_ok=True)
   return self.respond({'ok':True})
  d=self.readjson()
  with conn(True) as c:
   u,s=self.auth(c);self.csrf(s);uid=u['id']
   if p=='/api/heartbeat':return self.respond({'ok':True})
   if p=='/api/logout':c.execute('UPDATE sessions SET ended=? WHERE id=?',(t,s['id']));audit(c,uid,'logout');return self.respond({'ok':True},headers={'Set-Cookie':self.cookie('',0)})
   if u['temporary']:raise Err('ابتدا رمز را تغییر دهید',403)
   if p=='/api/account':
    if not admin(u):raise Err('دسترسی غیرمجاز',403)
    action=d['action'];target=d.get('uid');v=c.execute('SELECT * FROM users WHERE id=?',(target,)).fetchone()
    if action=='create':
     role=d.get('role','employee');role='admin' if role=='admin' else 'employee'
     if role=='admin' and u['role']!='owner':raise Err('فقط مدیر اصلی می‌تواند مدیر تعیین کند',403)
     fields=[str(d.get(k,'')).strip() for k in ('username','name','code','store')]
     if not all(fields[:3]) or any(len(x)>128 for x in fields) or not validpw(d.get('password')):raise Err('اطلاعات حساب نامعتبر')
     target=secrets.token_hex(12);c.execute('INSERT INTO users(id,username,name,code,store,role,password) VALUES(?,?,?,?,?,?,?)',(target,*fields,role,hashpw(d['password'])))
    else:
     if not v or target==uid or v['role']=='owner' or (v['role']=='admin' and u['role']!='owner'):raise Err('تغییر این حساب مجاز نیست',403)
     if action=='reset':
      if not validpw(d.get('password')) or not str(d.get('username','')).strip() or len(d['username'])>128:raise Err('رمز یا نام کاربری نامعتبر')
      c.execute('UPDATE users SET username=?,password=?,temporary=1 WHERE id=?',(d['username'].strip(),hashpw(d['password']),target))
     elif action=='toggle':c.execute('UPDATE users SET active=1-active WHERE id=?',(target,))
     elif action=='role':
      if u['role']!='owner':raise Err('فقط مدیر اصلی',403)
      c.execute("UPDATE users SET role=CASE WHEN role='admin' THEN 'employee' ELSE 'admin' END WHERE id=?",(target,))
     elif action=='delete':
      c.execute('DELETE FROM sessions WHERE uid=?',(target,));c.execute('DELETE FROM users WHERE id=?',(target,));st=state(c)
      for n in st['notifications']:n['recipients']=[x for x in n['recipients'] if x!=target]
      setstate(c,st)
     else:raise Err('عملیات نامعتبر')
     c.execute('UPDATE sessions SET ended=? WHERE uid=? AND ended IS NULL',(t,target))
    audit(c,uid,'account:'+action+':'+str(target));return self.respond({'ok':True})
   if p=='/api/state':
    st=state(c);patch=d.get('patch',{});allowed_admin={'categories','courses','notifications','evaluations'};allowed_own={'reads','progress','feedback','quizResults'}
    if not isinstance(patch,dict) or not set(patch)<=allowed_own|(allowed_admin if admin(u) else set()):raise Err('دسترسی غیرمجاز',403)
    for k,v in patch.items():
     old,new=v['old'],v['next']
     if k in allowed_admin:
      if st[k]!=old:raise Err('تغییر هم‌زمان؛ صفحه را تازه کنید',409)
      if type(new)!=type(st[k]):raise Err('ساختار نامعتبر')
      if k=='categories' and (len(new)>200 or any(not KEY.fullmatch(str(a)) or not isinstance(b,str) or not 1<=len(b)<=180 for a,b in new.items())):raise Err('سرفصل نامعتبر')
      if k=='courses':
       if len(new)>5000:raise Err('تعداد آموزش بیش از ظرفیت آزمایشی')
       ids=set()
       for x in new:
        if not isinstance(x,dict) or not KEY.fullmatch(str(x.get('id',''))) or x['id'] in ids or not isinstance(x.get('title'),str) or not 1<=len(x['title'])<=300 or x.get('category') not in st['categories'] or len(str(x.get('text','')))>100000:raise Err('آموزش نامعتبر')
        ids.add(x['id']);url=x.get('url','')
        if url and not str(url).startswith(('https://','http://')):raise Err('لینک نامعتبر')
        keys=[a.get('key') for a in x.get('attachments',[])]+[x.get('mediaVideo'),x.get('mediaImage')]
        if any(z and (not isinstance(z,str) or not c.execute('SELECT 1 FROM files WHERE id=?',(z,)).fetchone()) for z in keys):raise Err('فایل آموزش نامعتبر')
      if k=='notifications':
       for x in new:
        if not isinstance(x,dict) or not KEY.fullmatch(str(x.get('id',''))) or len(str(x.get('title','')))>300 or len(str(x.get('body','')))>10000 or not isinstance(x.get('recipients'),list):raise Err('اعلان نامعتبر')
      st[k]=new
     elif k in ('reads','progress'):
      if not isinstance(new,dict):raise Err('ساختار نامعتبر')
      for key,val in new.items():
       if key in old and old[key]==val:continue
       if not key.endswith('|'+uid):raise Err('دسترسی غیرمجاز',403)
       obj=key.rsplit('|',1)[0]
       if k=='reads':
        if not any(n['id']==obj and uid in n['recipients'] for n in st['notifications']):raise Err('اعلان نامعتبر',403)
        st[k].setdefault(key,stamp())
       else:
        if not any(x['id']==obj and (admin(u) or eligible(x,uid)) for x in st['courses']):raise Err('آموزش نامعتبر',403)
        pc=float(val.get('percent',0));seconds=float(val.get('seconds',0))
        if not 0<=pc<=100 or not 0<=seconds<=10000000:raise Err('پیشرفت نامعتبر')
        prev=st[k].get(key,{});st[k][key]={'percent':max(pc,prev.get('percent',0)),'seconds':max(seconds,prev.get('seconds',0)),'covered':[int(x) for x in val.get('covered',[])[:100000] if isinstance(x,(int,float)) and 0<=x<=1000000]}
     else:
      if not isinstance(new,list) or not isinstance(old,list):raise Err('ساختار نامعتبر')
      # Only append own submissions; results are self-reported practice, not certification.
      for x in new:
       if x in old:continue
       if x.get('user')!=uid:raise Err('دسترسی غیرمجاز',403)
       if k=='feedback':
        if not 1<=int(x.get('stars',0))<=5 or len(str(x.get('text','')))>5000:raise Err('نظر نامعتبر')
        obj={'user':uid,'stars':int(x['stars']),'kind':str(x.get('kind',''))[:100],'text':str(x.get('text','')),'date':stamp()}
       else:
        if float(x.get('score',-1)) not in (0,25,50,75,100):raise Err('نمره نامعتبر')
        obj={'user':uid,'score':float(x['score']),'date':stamp()}
       st[k].append(obj)
    setstate(c,st);audit(c,uid,'update:'+','.join(patch));return self.respond({'ok':True})
   raise Err('مسیر نامعتبر',404)
def cli():
 init();cmd=sys.argv[1] if len(sys.argv)>1 else 'serve'
 if cmd=='init-admin':
  p=getpass.getpass('New password for reza (12+ characters): ')
  if not validpw(p) or p!=getpass.getpass('Repeat password: '):sys.exit('Invalid password')
  secret=None
  with conn(True) as c:
   if c.execute("SELECT 1 FROM users WHERE role='owner'").fetchone():sys.exit('Owner already exists')
   c.execute('INSERT INTO users(id,username,name,code,store,role,password,temporary,otp) VALUES(?,?,?,?,?,?,?,0,?)',('manager','reza','مدیر واحد دریافت کالا','M01','مرکزی','owner',hashpw(p),secret))
  print('Admin reza created. Start the server with: python server.py serve')
 elif cmd=='backup':
  dest=Path(sys.argv[2]).resolve();dest.mkdir(mode=0o700,parents=True,exist_ok=True)
  with conn() as c:
   # server must be stopped for a coordinated media+database copy
   with sqlite3.connect(dest/'academy.sqlite3') as out:c.backup(out)
  shutil.copytree(MEDIA,dest/'media',dirs_exist_ok=True);os.chmod(dest/'academy.sqlite3',0o600);print('Backup complete. Protect the directory.')
 elif cmd=='restore':
  src=Path(sys.argv[2]).resolve()
  if not (src/'academy.sqlite3').is_file() or not (src/'media').is_dir():sys.exit('Backup incomplete')
  if input('Stop server first. Type RESTORE to overwrite current data: ')!='RESTORE':sys.exit('Cancelled')
  with sqlite3.connect(src/'academy.sqlite3') as s, sqlite3.connect(DB) as dest:s.backup(dest)
  shutil.rmtree(MEDIA);shutil.copytree(src/'media',MEDIA)
  with conn(True) as c:c.execute('UPDATE sessions SET ended=? WHERE ended IS NULL',(int(time.time()),))
  print('Restore complete; all sessions revoked.')
 else:
  if not SECURE and os.environ.get('ACADEMY_BIND','127.0.0.1')!='127.0.0.1':sys.exit('Use HTTPS reverse proxy for non-local access')
  print('Academy server at',ORIGIN,flush=True);ThreadingHTTPServer((os.environ.get('ACADEMY_BIND','127.0.0.1'),int(os.environ.get('ACADEMY_PORT','8080'))),Handler).serve_forever()
if __name__=='__main__':cli()
