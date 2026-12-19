"""Smart School — offline local web server (Python 3.10+, no pip packages)."""
import hashlib, hmac, json, os, re, secrets, sqlite3, getpass, string
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlsplit
from time import time

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get("SMARTSCHOOL_DB", ROOT / "smart_school.db"))
PORT = int(os.environ.get("SMARTSCHOOL_PORT", "8000"))
PAGES = {"index", "admin", "schedule", "news", "achievements", "led", "ai", "bells", "safety", "education", "login", "register"}
CLASSES = [f"{g}А" for g in range(1,12)] + ["1Ә","1Б","5Р","6Ғ","7Р","8Ә","9Ә"]
CLASSES.sort(key=lambda x: (int(re.match(r'\d+',x).group()),x))
DAYS = ["Дүйсенбі","Сейсенбі","Сәрсенбі","Бейсенбі","Жұма"]
BELL = [
    [["08:00","08:45"],["08:50","09:35"],["09:40","10:25"],["10:45","11:30"],["11:40","12:25"],["12:35","13:20"],["13:25","14:10"]],
    [["13:30","14:15"],["14:20","15:05"],["15:10","15:55"],["16:15","17:00"],["17:10","17:55"],["18:05","18:50"],["18:55","19:40"]]
]
NEWS = [
 {"title":"Ата-аналар жиналысы","text":"Жұма күні сағат 18:00-де 1–11 сыныптар арасында ата-аналар жиналысы өтеді.","type":"Хабарландыру","date":"15 қараша"},
 {"title":"Абай онкүндігі","text":"10–20 қазан аралығында мәнерлеп оқу сайысы өтеді.","type":"Іс-шара","date":"12 қазан"},
 {"title":"Тарих апталығы","text":"5–11 сыныптарға тарихи квест ұйымдастырылады.","type":"Іс-шара","date":"20 қазан"},
 {"title":"Математика онкүндігі","text":"Логикалық ойындар жарысына қатысуға шақырамыз.","type":"Іс-шара","date":"22 қазан"}
]
def now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def connect():
    db=sqlite3.connect(DB,timeout=15)
    db.row_factory=sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db
def hash_password(p,salt=None):
    salt=salt or secrets.token_bytes(16)
    d=hashlib.pbkdf2_hmac("sha256",p.encode(),salt,600000)
    return f"pbkdf2_sha256$600000${salt.hex()}${d.hex()}"
def verify(p,encoded):
    try:
        alg,n,salt,d=encoded.split("$")
        if alg!="pbkdf2_sha256": return False
        return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256",p.encode(),bytes.fromhex(salt),int(n)),bytes.fromhex(d))
    except (ValueError,TypeError): return False
def strong(p): return isinstance(p,str) and 8<=len(p)<=128 and all(re.search(x,p) for x in (r"[A-Z]",r"[a-z]",r"[0-9]")) and any(c in string.punctuation for c in p)
def required(d,key,maxlen=200):
    value=d.get(key)
    if not isinstance(value,str) or not value.strip() or len(value.strip())>maxlen: raise ValueError("Өрістерді дұрыс толтырыңыз")
    return value.strip()
def number(d,key,lo,hi):
    value=d.get(key)
    if isinstance(value,bool) or not isinstance(value,int) or not lo<=value<=hi: raise ValueError("Сандық мән дұрыс емес")
    return value
def public_user(row):
    return {k:row[k] for k in ("id","name","username","email","role","created_at")}
def select(db,sql,args=()): return [dict(x) for x in db.execute(sql,args)]
def init_db():
    DB.parent.mkdir(parents=True,exist_ok=True)
    with closing(connect()) as db, db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, username TEXT NOT NULL UNIQUE COLLATE NOCASE, email TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'customer', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS login_history(id INTEGER PRIMARY KEY,user_id INTEGER,username TEXT,role TEXT,login_at TEXT,status TEXT DEFAULT 'success',action TEXT DEFAULT 'login');
        CREATE TABLE IF NOT EXISTS ux_tests(id INTEGER PRIMARY KEY,participant TEXT,task TEXT,seconds INTEGER,success INTEGER,rating INTEGER,notes TEXT,created_at TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),expires REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS news(id INTEGER PRIMARY KEY,title TEXT,text TEXT,type TEXT,date TEXT);
        CREATE TABLE IF NOT EXISTS students(id INTEGER PRIMARY KEY,name TEXT,className TEXT);
        CREATE TABLE IF NOT EXISTS lessons(className TEXT,day INTEGER,shift INTEGER,slot INTEGER,subject TEXT,room TEXT,PRIMARY KEY(className,day,shift,slot));
        CREATE TABLE IF NOT EXISTS education(id INTEGER PRIMARY KEY,title TEXT,grades TEXT,day TEXT,schedule TEXT,room TEXT,teacher TEXT);
        """)
        # Preserve users/history from the previous SmartSchool server.
        for t,cols in {"login_history":{"status":"TEXT DEFAULT 'success'","action":"TEXT DEFAULT 'login'"},"ux_tests":{"created_at":"TEXT DEFAULT ''"}}.items():
            existing={x[1] for x in db.execute(f"PRAGMA table_info({t})")}
            for c,decl in cols.items():
                if c not in existing: db.execute(f"ALTER TABLE {t} ADD COLUMN {c} {decl}")
        db.execute("UPDATE users SET role='customer' WHERE role='user'")
        if not db.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            p=os.environ.get("SMARTSCHOOL_ADMIN_PASSWORD","")
            if not p:
                print("Алғашқы іске қосу: admin аккаунтының құпиясөзін орнатыңыз.")
                while True:
                    p=getpass.getpass("Құпиясөз (8+ таңба, A-Z, a-z, 0-9, арнайы белгі): ")
                    if strong(p) and p==getpass.getpass("Құпиясөзді қайталаңыз: "): break
                    print("Талаптар орындалмады немесе құпиясөздер сәйкес емес.")
            if not strong(p): raise SystemExit("SMARTSCHOOL_ADMIN_PASSWORD талаптарға сай емес.")
            db.execute("INSERT INTO users(name,username,email,password_hash,role,created_at) VALUES(?,?,?,?,?,?)",("Әкімші","admin","admin@smartschool.local",hash_password(p),"admin",now()))
        if not db.execute("SELECT 1 FROM settings WHERE key='seeded_v2'").fetchone():
            for key,v in {"school":"№101 орта мектеп","year":"2026–2027","quote":"Білім — таусылмайтын байлық.","seeded_v2":"yes"}.items(): db.execute("INSERT OR IGNORE INTO settings VALUES (?,?)",(key,v))
            if not db.execute("SELECT 1 FROM news").fetchone():
                db.executemany("INSERT INTO news(title,text,type,date)VALUES(:title,:text,:type,:date)",NEWS)
            if not db.execute("SELECT 1 FROM students").fetchone():
                db.executemany("INSERT INTO students(name,className) VALUES(?,?)",[("Жалғасбай Нұрай","6Ғ"),("Асқар Асқаров","9А")])
            if not db.execute("SELECT 1 FROM lessons").fetchone():
                for cls in CLASSES:
                    g=int(re.match(r'\d+',cls).group())
                    arr=["Сынып сағаты","Математика","Әліппе / Ана тілі","Дене шынықтыру","Дүниетану","Көркем еңбек","Қазақ тілі"] if g<=4 else ["Сынып сағаты","Математика","Қазақ тілі","Дене шынықтыру","Информатика","Тарих","Ағылшын тілі"] if g<=6 else ["Сынып сағаты","Математика","Қазақ тілі","Дене шынықтыру","Информатика","Химия","Физика"]
                    for day in range(5):
                        for sh in (1,2):
                            count=(4+(day%2) if g<=4 else 5+(day%2) if g<=6 else 6+(day%2))
                            for i in range(count):
                                subject=arr[(i+day+g+sh)%len(arr)]
                                room="Спортзал" if subject=="Дене шынықтыру" else str(100+g)
                                db.execute("INSERT INTO lessons VALUES(?,?,?,?,?,?)",(cls,day,sh,i+1,subject,room))
            if not db.execute("SELECT 1 FROM education").fetchone():
                db.executemany("INSERT INTO education(title,grades,day,schedule,room,teacher)VALUES(?,?,?,?,?,?)",[
                ("Робототехника","5–11 сынып","Сәрсенбі","15:00–16:00","301","Үйірме жетекшісі"),("Шахмат","1–11 сынып","Дүйсенбі","14:30–15:30","105","Үйірме жетекшісі"),("Волейбол","5–11 сынып","Жұма","16:00–17:00","Спортзал","Дене тәрбиесі мұғалімі")])
        db.execute("DELETE FROM sessions WHERE expires<=?",(time(),))

class Handler(BaseHTTPRequestHandler):
    def reply(self,status,data,kind="application/json; charset=utf-8",headers=()):
        if kind.startswith("application/json"): data=json.dumps(data,ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type",kind)
        self.send_header("Content-Length",str(len(data)))
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Referrer-Policy","same-origin")
        self.send_header("X-Frame-Options","SAMEORIGIN")
        for k,v in headers:self.send_header(k,v)
        self.end_headers(); self.wfile.write(data)
    def error(self,status,msg): return self.reply(status,{"error":msg})
    def redirect(self,url): return self.reply(303,b"","text/plain",(("Location",url),))
    def token(self):
        c=SimpleCookie()
        try: c.load(self.headers.get("Cookie","")); return c["ss_token"].value if "ss_token" in c else ""
        except Exception:return ""
    def user(self):
        token=self.token()
        if not token:return None
        with closing(connect()) as db:
            return db.execute("SELECT users.* FROM sessions JOIN users ON users.id=sessions.user_id WHERE token_hash=? AND expires>?",(hashlib.sha256(token.encode()).hexdigest(),time())).fetchone()
    def json_body(self):
        if self.headers.get("Content-Type","").split(";")[0]!="application/json":raise ValueError("JSON керек")
        origin=self.headers.get("Origin")
        if origin and urlsplit(origin).netloc!=self.headers.get("Host"):raise PermissionError("Сыртқы сұрауға рұқсат жоқ")
        n=int(self.headers.get("Content-Length","0"))
        if not 0<n<=50000:raise ValueError("Деректер көлемі жарамсыз")
        obj=json.loads(self.rfile.read(n))
        if not isinstance(obj,dict):raise ValueError("JSON объект қажет")
        return obj
    def session(self,db,user,action,status=200):
        token=secrets.token_urlsafe(32)
        db.execute("DELETE FROM sessions WHERE expires<=?",(time(),))
        old=self.token()
        if old: db.execute("DELETE FROM sessions WHERE token_hash=?",(hashlib.sha256(old.encode()).hexdigest(),))
        db.execute("INSERT INTO sessions VALUES(?,?,?)",(hashlib.sha256(token.encode()).hexdigest(),user["id"],time()+28800))
        db.execute("INSERT INTO login_history(user_id,username,role,login_at,status,action)VALUES(?,?,?,?,?,?)",(user["id"],user["username"],user["role"],now(),"success",action))
        db.commit()
        return self.reply(status,{"user":public_user(user)},headers=(("Set-Cookie",f"ss_token={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"),))
    def do_GET(self):
        path=urlsplit(self.path).path
        user=self.user()
        if path in ("/style.css","/script.js"):
            f=ROOT/path[1:]
            return self.reply(200,f.read_bytes(),"text/css; charset=utf-8" if path.endswith("css") else "text/javascript; charset=utf-8")
        if path=="/":return self.redirect("/index.html" if user else "/login.html")
        if path.endswith(".html") and path[1:-5] in PAGES:
            page=path[1:-5]
            if not user and page not in ("login","register"): return self.redirect("/login.html")
            if user and page in ("login","register"):return self.redirect("/admin.html" if user["role"]=="admin" else "/index.html")
            if page=="admin" and user["role"]!="admin": return self.redirect("/index.html?denied=1")
            # Each allowed page has its own HTML document.
            f=ROOT/(page+".html")
            if not f.is_file():return self.error(404,"Бет табылмады")
            return self.reply(200,f.read_bytes(),"text/html; charset=utf-8")
        if path=="/api/me": return self.reply(200,{"user":public_user(user) if user else None})
        if not user: return self.error(401,"Жүйеге кіріңіз")
        with closing(connect()) as db:
            if path=="/api/data":
                data={"settings":{r["key"]:r["value"] for r in db.execute("SELECT * FROM settings WHERE key!='seeded_v2'")},"classes":CLASSES,"days":DAYS,"bells":BELL,"news":select(db,"SELECT * FROM news ORDER BY id DESC"),"lessons":select(db,"SELECT * FROM lessons ORDER BY slot"),"education":select(db,"SELECT * FROM education ORDER BY id DESC")}
                if user["role"]=="admin": data["students"]=select(db,"SELECT * FROM students ORDER BY id DESC")
                return self.reply(200,data)
            if path in ("/api/users","/api/history","/api/ux","/api/admin"):
                if user["role"]!="admin":return self.error(403,"Бұл бөлім тек әкімшіге арналған")
                data={"users":select(db,"SELECT id,name,username,email,role,created_at FROM users ORDER BY id DESC"),"history":select(db,"SELECT * FROM login_history ORDER BY id DESC"),"ux":select(db,"SELECT * FROM ux_tests ORDER BY id DESC")}
                if path=="/api/admin":return self.reply(200,data)
                key=path.split("/")[-1]
                return self.reply(200,{"users":data[key]} if key=="users" else {"rows":data[key]})
        return self.error(404,"Мекенжай табылмады")
    def do_POST(self):
        try:
            path=urlsplit(self.path).path; d=self.json_body()
            with closing(connect()) as db,db:
                if path=="/api/register":
                    name=required(d,"name",100); username=required(d,"username",32); email=required(d,"email",254).lower(); p=d.get("password")
                    if len(name)<2 or not re.fullmatch(r"[A-Za-z0-9_]{3,32}",username):raise ValueError("Логин 3–32 таңба (латын әріптері, сан, _) болуы керек.")
                    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email):raise ValueError("Email жарамсыз")
                    if not strong(p):raise ValueError("Құпиясөз кемінде 8 таңба, бас/кіші әріп, сан және арнайы белгі қамтуы керек.")
                    if p!=d.get("confirm"):raise ValueError("Құпиясөздер сәйкес емес")
                    try:cur=db.execute("INSERT INTO users(name,username,email,password_hash,role,created_at)VALUES(?,?,?,?,?,?)",(name,username,email,hash_password(p),"customer",now()))
                    except sqlite3.IntegrityError:return self.error(409,"Логин немесе email бұрын тіркелген")
                    return self.session(db,db.execute("SELECT * FROM users WHERE id=?",(cur.lastrowid,)).fetchone(),"register",201)
                if path=="/api/login":
                    username=required(d,"username",254); p=d.get("password","")
                    if not isinstance(p,str) or not 1<=len(p)<=128:raise ValueError("Құпиясөз жарамсыз")
                    user=db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",(username,username)).fetchone()
                    # Limit repeated failed attempts for the same account over 5 minutes.
                    since=datetime.fromtimestamp(time()-300,timezone.utc).isoformat(timespec="seconds")
                    account=user["username"] if user else username
                    n=db.execute("SELECT count(*) FROM login_history WHERE username=? COLLATE NOCASE AND status='failed' AND login_at>=?",(account,since)).fetchone()[0]
                    if n>=10:return self.error(429,"Тым көп қате әрекет. 5 минут күтіңіз.")
                    if not user or not verify(p,user["password_hash"]):
                        db.execute("INSERT INTO login_history(user_id,username,role,login_at,status,action)VALUES(?,?,?,?,?,?)",(user["id"] if user else None,account,user["role"] if user else "—",now(),"failed","login"))
                        db.commit();return self.error(401,"Логин немесе құпиясөз қате")
                    return self.session(db,user,"login")
                user=self.user()
                if path=="/api/logout":
                    db.execute("DELETE FROM sessions WHERE token_hash=?",(hashlib.sha256(self.token().encode()).hexdigest(),))
                    if user:db.execute("INSERT INTO login_history(user_id,username,role,login_at,status,action)VALUES(?,?,?,?,?,?)",(user["id"],user["username"],user["role"],now(),"success","logout"))
                    db.commit();return self.reply(200,{"ok":True},headers=(("Set-Cookie","ss_token=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),))
                if not user:return self.error(401,"Жүйеге кіріңіз")
                if user["role"]!="admin":return self.error(403,"Тек әкімші өзгерте алады")
                if path=="/api/settings":
                    for key,maxlen in (("school",120),("year",40),("quote",500)):
                        v=required(d,key,maxlen);db.execute("INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(key,v))
                elif path=="/api/news":
                    title=required(d,"title",150); body=required(d,"text",3000); typ=required(d,"type",40)
                    if typ not in ("Хабарландыру","Іс-шара","Асхана","Маңызды"):raise ValueError("Санат жарамсыз")
                    db.execute("INSERT INTO news(title,text,type,date)VALUES(?,?,?,?)",(title,body,typ,now()))
                elif path=="/api/students":
                    name=required(d,"name",100);cls=required(d,"className",10)
                    if cls not in CLASSES:raise ValueError("Сынып жарамсыз")
                    if db.execute("SELECT 1 FROM students WHERE name=? COLLATE NOCASE AND className=?",(name,cls)).fetchone():return self.error(409,"Оқушы бұрын қосылған")
                    db.execute("INSERT INTO students(name,className)VALUES(?,?)",(name,cls))
                elif path=="/api/lessons":
                    cls=required(d,"className",10);day=number(d,"day",0,4);shift=number(d,"shift",1,2);slot=number(d,"slot",1,7)
                    if cls not in CLASSES:raise ValueError("Сынып жарамсыз")
                    if d.get("remove") is True:db.execute("DELETE FROM lessons WHERE className=? AND day=? AND shift=? AND slot=?",(cls,day,shift,slot))
                    else:
                        subject=required(d,"subject",120);room=required(d,"room",30)
                        db.execute("INSERT INTO lessons VALUES(?,?,?,?,?,?) ON CONFLICT(className,day,shift,slot) DO UPDATE SET subject=excluded.subject,room=excluded.room",(cls,day,shift,slot,subject,room))
                elif path=="/api/education":
                    vals=[required(d,k,100) for k in ("title","grades","day","schedule","room","teacher")]
                    if vals[2] not in DAYS:raise ValueError("Апта күні жарамсыз")
                    db.execute("INSERT INTO education(title,grades,day,schedule,room,teacher)VALUES(?,?,?,?,?,?)",vals)
                elif path=="/api/ux":
                    vals=(required(d,"participant",100),required(d,"task",200),number(d,"seconds",0,86400),number(d,"success",0,1),number(d,"rating",1,5),str(d.get("notes",""))[:1000],now())
                    db.execute("INSERT INTO ux_tests(participant,task,seconds,success,rating,notes,created_at)VALUES(?,?,?,?,?,?,?)",vals)
                elif path=="/api/delete":
                    table=d.get("table");ident=number(d,"id",1,2**53-1)
                    if table not in ("news","students","education","ux_tests"):raise ValueError("Бөлім жарамсыз")
                    cur=db.execute(f"DELETE FROM {table} WHERE id=?",(ident,))
                    if cur.rowcount==0:return self.error(404,"Жазба табылмады")
                else:return self.error(404,"Мекенжай табылмады")
                db.commit();return self.reply(200,{"ok":True})
        except PermissionError as e:return self.error(403,str(e))
        except (ValueError,TypeError,KeyError) as e:return self.error(400,str(e) or "Деректер дұрыс емес")
        except sqlite3.Error as e:
            print("Database error:",type(e).__name__,flush=True);return self.error(500,"Деректер базасына жазу кезінде қате шықты")

if __name__=="__main__":
    try:
        init_db()
        server=ThreadingHTTPServer(("127.0.0.1",PORT),Handler)
        print(f"Smart School іске қосылды: http://127.0.0.1:{PORT} — браузерден ашыңыз.",flush=True)
        server.serve_forever()
    except KeyboardInterrupt:print("\nСервер тоқтатылды.")
    except OSError as e:print(f"Серверді ашу мүмкін болмады: {e}. Басқа серверді тоқтатып, қайта іске қосыңыз.")
