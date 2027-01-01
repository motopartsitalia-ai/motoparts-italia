import os, sqlite3, secrets, hashlib, hmac, csv, io, json, uuid
from functools import wraps
from flask import Flask, request, jsonify, session, send_from_directory, Response, url_for
from werkzeug.utils import secure_filename

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "motoparts.db")
app = Flask(__name__, static_folder="static")
app.secret_key = os.environ.get("SECRET_KEY", "cambia-questa-chiave-prima-della-pubblicazione")
UPLOAD_DIR = os.path.join(BASE, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "webp"}

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    con = db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('private','shop')),
      city TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS listings(
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
      title TEXT NOT NULL, brand TEXT NOT NULL, model TEXT NOT NULL, year TEXT NOT NULL,
      category TEXT NOT NULL, condition TEXT NOT NULL, price REAL NOT NULL,
      city TEXT NOT NULL, description TEXT DEFAULT '', oem_code TEXT DEFAULT '',
      status TEXT DEFAULT 'active', image_paths TEXT DEFAULT '[]', created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS wanted(
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
      description TEXT NOT NULL, brand TEXT DEFAULT '', model TEXT DEFAULT '', year TEXT DEFAULT '',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS messages(
      id INTEGER PRIMARY KEY AUTOINCREMENT, sender_id INTEGER NOT NULL REFERENCES users(id),
      receiver_id INTEGER NOT NULL REFERENCES users(id), listing_id INTEGER REFERENCES listings(id),
      body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS favorites(
      user_id INTEGER NOT NULL REFERENCES users(id), listing_id INTEGER NOT NULL REFERENCES listings(id),
      PRIMARY KEY(user_id, listing_id)
    );
    """)
    # Migrazione automatica per database creati con la versione precedente.
    cols = [r[1] for r in con.execute("PRAGMA table_info(listings)").fetchall()]
    if "image_paths" not in cols:
        con.execute("ALTER TABLE listings ADD COLUMN image_paths TEXT DEFAULT '[]'")
    con.commit()
    con.close()

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def user_from_session():
    if not session.get("user_id"): return None
    con = db()
    u = con.execute("SELECT id,name,email,role,city FROM users WHERE id=?", (session["user_id"],)).fetchone()
    con.close()
    return dict(u) if u else None

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not user_from_session(): return jsonify(error="Accesso richiesto"), 401
        return fn(*args, **kwargs)
    return wrapped

def hash_password(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 240000).hex()
    return f"{salt}${digest}"

def check_password(pw, stored):
    salt, digest = stored.split("$", 1)
    return hmac.compare_digest(hash_password(pw, salt).split("$",1)[1], digest)

@app.get("/")
def home(): return send_from_directory("static", "index.html")

@app.get("/api/me")
def me(): return jsonify(user=user_from_session())

@app.post("/api/register")
def register():
    d=request.get_json(force=True)
    required=["name","email","password","role","city"]
    if any(not str(d.get(k,"")).strip() for k in required): return jsonify(error="Compila tutti i campi obbligatori"),400
    if d["role"] not in ("private","shop"): return jsonify(error="Tipo account non valido"),400
    if len(d["password"])<8: return jsonify(error="La password deve avere almeno 8 caratteri"),400
    con=db()
    try:
        cur=con.execute("INSERT INTO users(name,email,password_hash,role,city) VALUES(?,?,?,?,?)",
          (d["name"].strip(),d["email"].strip().lower(),hash_password(d["password"]),d["role"],d["city"].strip()))
        con.commit(); session["user_id"]=cur.lastrowid
    except sqlite3.IntegrityError:
        con.close(); return jsonify(error="Email già registrata"),409
    con.close(); return jsonify(user=user_from_session()),201

@app.post("/api/login")
def login():
    d=request.get_json(force=True); con=db()
    u=con.execute("SELECT * FROM users WHERE email=?",(str(d.get("email","")).lower().strip(),)).fetchone(); con.close()
    if not u or not check_password(str(d.get("password","")),u["password_hash"]): return jsonify(error="Email o password non corretti"),401
    session["user_id"]=u["id"]; return jsonify(user=user_from_session())

@app.post("/api/logout")
def logout(): session.clear(); return jsonify(ok=True)

@app.get("/api/listings")
def listings():
    q=request.args.get("q","").strip(); cat=request.args.get("category","").strip()
    sql="""SELECT l.*,u.name seller,u.role seller_type FROM listings l JOIN users u ON u.id=l.user_id WHERE l.status='active'"""
    args=[]
    if q:
        sql += " AND (l.title LIKE ? OR l.brand LIKE ? OR l.model LIKE ? OR l.oem_code LIKE ?)"
        args += [f"%{q}%"]*4
    if cat: sql += " AND l.category=?"; args.append(cat)
    sql += " ORDER BY l.created_at DESC"
    con=db(); rows=con.execute(sql,args).fetchall(); con.close()
    items=[]
    for r in rows:
        item=dict(r); item["images"]=json.loads(item.get("image_paths") or "[]")
        item["is_owner"]=(session.get("user_id")==item["user_id"])
        items.append(item)
    return jsonify(items=items)

@app.post("/api/listings")
@login_required
def create_listing():
    d=request.form if request.form else request.get_json(force=True)
    u=user_from_session()
    fields=["title","brand","model","year","category","condition","price","city"]
    if any(not str(d.get(k," ")).strip() for k in fields): return jsonify(error="Mancano alcuni campi obbligatori"),400
    try: price=float(d["price"])
    except: return jsonify(error="Prezzo non valido"),400
    if price<0: return jsonify(error="Prezzo non valido"),400
    saved=[]
    for f in request.files.getlist("photos")[:5]:
        if f and f.filename and allowed_file(f.filename):
            ext=f.filename.rsplit(".",1)[1].lower(); name=uuid.uuid4().hex+"."+ext
            f.save(os.path.join(UPLOAD_DIR,name)); saved.append(name)
    con=db()
    cur=con.execute("""INSERT INTO listings(user_id,title,brand,model,year,category,condition,price,city,description,oem_code,image_paths)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",(u["id"],d["title"],d["brand"],d["model"],d["year"],d["category"],d["condition"],price,d["city"],d.get("description",""),d.get("oem_code",""),json.dumps(saved)))
    con.commit(); item=con.execute("SELECT * FROM listings WHERE id=?",(cur.lastrowid,)).fetchone(); con.close()
    return jsonify(item=dict(item)),201

@app.put("/api/listings/<int:listing_id>")
@login_required
def update_listing(listing_id):
    d=request.get_json(force=True); con=db()
    row=con.execute("SELECT * FROM listings WHERE id=?",(listing_id,)).fetchone()
    if not row: con.close(); return jsonify(error="Annuncio non trovato"),404
    if row["user_id"] != session["user_id"]: con.close(); return jsonify(error="Puoi modificare solo i tuoi annunci"),403
    fields=["title","brand","model","year","category","condition","price","city","description","oem_code"]
    values={k:d.get(k,row[k]) for k in fields}
    try: values["price"]=float(values["price"])
    except: con.close(); return jsonify(error="Prezzo non valido"),400
    required=["title","brand","model","year","category","condition","city"]
    if any(not str(values[k]).strip() for k in required) or values["price"]<0:
        con.close(); return jsonify(error="Controlla i campi obbligatori"),400
    con.execute("UPDATE listings SET title=?,brand=?,model=?,year=?,category=?,condition=?,price=?,city=?,description=?,oem_code=? WHERE id=?",
      tuple(values[k] for k in fields)+(listing_id,))
    con.commit(); con.close(); return jsonify(ok=True)

@app.delete("/api/listings/<int:listing_id>")
@login_required
def delete_listing(listing_id):
    con=db(); row=con.execute("SELECT user_id,image_paths FROM listings WHERE id=?",(listing_id,)).fetchone()
    if not row: con.close(); return jsonify(error="Annuncio non trovato"),404
    if row["user_id"] != session["user_id"]: con.close(); return jsonify(error="Puoi eliminare solo i tuoi annunci"),403
    for name in json.loads(row["image_paths"] or "[]"):
        try: os.remove(os.path.join(UPLOAD_DIR,os.path.basename(name)))
        except OSError: pass
    con.execute("DELETE FROM favorites WHERE listing_id=?",(listing_id,))
    con.execute("DELETE FROM listings WHERE id=?",(listing_id,)); con.commit(); con.close()
    return jsonify(ok=True)

@app.get("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(UPLOAD_DIR, filename)

@app.post("/api/wanted")
@login_required
def wanted():
    d=request.get_json(force=True); desc=str(d.get("description","")).strip()
    if not desc: return jsonify(error="Descrivi il ricambio cercato"),400
    con=db(); cur=con.execute("INSERT INTO wanted(user_id,description,brand,model,year) VALUES(?,?,?,?,?)",
      (session["user_id"],desc,d.get("brand",""),d.get("model",""),d.get("year","")))
    con.commit(); con.close(); return jsonify(id=cur.lastrowid,ok=True),201

@app.post("/api/messages")
@login_required
def message():
    d=request.get_json(force=True); body=str(d.get("body","")).strip()
    if not body: return jsonify(error="Messaggio vuoto"),400
    con=db(); listing=con.execute("SELECT user_id FROM listings WHERE id=?",(d.get("listing_id"),)).fetchone()
    if not listing: con.close(); return jsonify(error="Annuncio non trovato"),404
    if listing["user_id"]==session["user_id"]: con.close(); return jsonify(error="Non puoi contattare te stesso"),400
    cur=con.execute("INSERT INTO messages(sender_id,receiver_id,listing_id,body) VALUES(?,?,?,?)",
      (session["user_id"],listing["user_id"],d["listing_id"],body))
    con.commit(); con.close(); return jsonify(id=cur.lastrowid,ok=True),201

@app.get("/api/messages")
@login_required
def inbox():
    con=db(); rows=con.execute("""SELECT m.*,s.name sender,r.name receiver,l.title listing_title FROM messages m
      JOIN users s ON s.id=m.sender_id JOIN users r ON r.id=m.receiver_id LEFT JOIN listings l ON l.id=m.listing_id
      WHERE sender_id=? OR receiver_id=? ORDER BY created_at DESC""",(session["user_id"],session["user_id"])).fetchall(); con.close()
    return jsonify(items=[dict(r) for r in rows])

@app.post("/api/favorites/<int:listing_id>")
@login_required
def favorite(listing_id):
    con=db(); exists=con.execute("SELECT 1 FROM favorites WHERE user_id=? AND listing_id=?",(session["user_id"],listing_id)).fetchone()
    if exists: con.execute("DELETE FROM favorites WHERE user_id=? AND listing_id=?",(session["user_id"],listing_id)); saved=False
    else: con.execute("INSERT OR IGNORE INTO favorites VALUES(?,?)",(session["user_id"],listing_id)); saved=True
    con.commit(); con.close(); return jsonify(saved=saved)

@app.post("/api/import-csv")
@login_required
def import_csv():
    u=user_from_session()
    if u["role"]!="shop": return jsonify(error="Importazione riservata ai profili negozio"),403
    f=request.files.get("file")
    if not f: return jsonify(error="Seleziona un CSV"),400
    try: text=f.stream.read().decode("utf-8-sig"); reader=csv.DictReader(io.StringIO(text))
    except: return jsonify(error="File CSV non leggibile"),400
    required={"title","brand","model","year","category","condition","price","city"}
    if not required.issubset(set(reader.fieldnames or [])): return jsonify(error="Colonne richieste: "+", ".join(sorted(required))),400
    con=db(); count=0
    for row in reader:
        try: price=float(row["price"])
        except: continue
        con.execute("""INSERT INTO listings(user_id,title,brand,model,year,category,condition,price,city,description,oem_code)
          VALUES(?,?,?,?,?,?,?,?,?,?,?)""",(u["id"],row["title"],row["brand"],row["model"],row["year"],row["category"],row["condition"],price,row["city"],row.get("description",""),row.get("oem_code",""))); count+=1
    con.commit(); con.close(); return jsonify(imported=count)

if __name__=="__main__":
    init_db()
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT",5000)), debug=False)
