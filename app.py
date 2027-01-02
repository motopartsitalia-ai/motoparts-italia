import os, secrets, hashlib, hmac, csv, io, json, uuid
from functools import wraps
from flask import Flask, request, jsonify, session, send_from_directory
from werkzeug.utils import secure_filename
import psycopg2
from psycopg2.extras import RealDictCursor
from psycopg2 import errors

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__, static_folder="static")
app.secret_key = os.environ.get("SECRET_KEY", "CAMBIA-QUESTA-CHIAVE-IN-RENDER")
UPLOAD_DIR = os.path.join(BASE, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "webp"}

# In Render aggiungere DATABASE_URL nelle Environment Variables, usando la stringa Neon.
def db():
    url = os.environ.get("DATABASE_URL")
    if not url:
        raise RuntimeError("DATABASE_URL non configurata nelle variabili ambiente di Render")
    con = psycopg2.connect(url, cursor_factory=RealDictCursor, sslmode="require")
    return con

def init_db():
    con = db()
    try:
        with con.cursor() as cur:
            cur.execute("""
            CREATE TABLE IF NOT EXISTS users(
              id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
              password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('private','shop')),
              city TEXT NOT NULL,
              phone TEXT DEFAULT '',
              whatsapp TEXT DEFAULT '',
              show_phone BOOLEAN NOT NULL DEFAULT FALSE,
              show_whatsapp BOOLEAN NOT NULL DEFAULT FALSE,
              created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            ALTER TABLE users ADD COLUMN IF NOT EXISTS phone TEXT DEFAULT '';
            ALTER TABLE users ADD COLUMN IF NOT EXISTS whatsapp TEXT DEFAULT '';
            ALTER TABLE users ADD COLUMN IF NOT EXISTS show_phone BOOLEAN NOT NULL DEFAULT FALSE;
            ALTER TABLE users ADD COLUMN IF NOT EXISTS show_whatsapp BOOLEAN NOT NULL DEFAULT FALSE;
            CREATE TABLE IF NOT EXISTS listings(
              id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id),
              title TEXT NOT NULL, brand TEXT NOT NULL, model TEXT NOT NULL, year TEXT NOT NULL,
              category TEXT NOT NULL, condition TEXT NOT NULL, price DOUBLE PRECISION NOT NULL,
              city TEXT NOT NULL, description TEXT DEFAULT '', oem_code TEXT DEFAULT '',
              status TEXT DEFAULT 'active', image_paths TEXT DEFAULT '[]', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS wanted(
              id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id),
              description TEXT NOT NULL, brand TEXT DEFAULT '', model TEXT DEFAULT '', year TEXT DEFAULT '',
              created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS messages(
              id BIGSERIAL PRIMARY KEY, sender_id BIGINT NOT NULL REFERENCES users(id),
              receiver_id BIGINT NOT NULL REFERENCES users(id), listing_id BIGINT REFERENCES listings(id),
              body TEXT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS favorites(
              user_id BIGINT NOT NULL REFERENCES users(id), listing_id BIGINT NOT NULL REFERENCES listings(id),
              PRIMARY KEY(user_id, listing_id)
            );
            ALTER TABLE listings ADD COLUMN IF NOT EXISTS image_paths TEXT DEFAULT '[]';
            """)
        con.commit()
    finally:
        con.close()

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def user_from_session():
    if not session.get("user_id"): return None
    con = db()
    try:
        with con.cursor() as cur:
            cur.execute("SELECT id,name,email,role,city,phone,whatsapp,show_phone,show_whatsapp FROM users WHERE id=%s", (session["user_id"],))
            u = cur.fetchone()
        return dict(u) if u else None
    finally: con.close()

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
def home(): return send_from_directory(BASE, "index.html")

@app.get("/api/me")
def me(): return jsonify(user=user_from_session())

@app.put("/api/profile")
@login_required
def update_profile():
    d = request.get_json(force=True)
    phone = str(d.get("phone", "")).strip()
    whatsapp = str(d.get("whatsapp", phone)).strip()
    show_phone = bool(d.get("show_phone", False))
    show_whatsapp = bool(d.get("show_whatsapp", False))
    con = db()
    try:
        with con.cursor() as cur:
            cur.execute(
                """UPDATE users
                   SET phone=%s, whatsapp=%s, show_phone=%s, show_whatsapp=%s
                   WHERE id=%s""",
                (phone, whatsapp, show_phone, show_whatsapp, session["user_id"])
            )
        con.commit()
    finally:
        con.close()
    return jsonify(user=user_from_session())

@app.post("/api/register")
def register():
    d=request.get_json(force=True)
    required=["name","email","password","role","city"]
    if any(not str(d.get(k," ")).strip() for k in required): return jsonify(error="Compila tutti i campi obbligatori"),400
    if d["role"] not in ("private","shop"): return jsonify(error="Tipo account non valido"),400
    if len(d["password"])<8: return jsonify(error="La password deve avere almeno 8 caratteri"),400
    con=db()
    try:
        with con.cursor() as cur:
            cur.execute("INSERT INTO users(name,email,password_hash,role,city) VALUES(%s,%s,%s,%s,%s) RETURNING id",
              (d["name"].strip(),d["email"].strip().lower(),hash_password(d["password"]),d["role"],d["city"].strip()))
            session["user_id"]=cur.fetchone()["id"]
        con.commit()
    except psycopg2.errors.UniqueViolation:
        con.rollback(); return jsonify(error="Email già registrata"),409
    finally: con.close()
    return jsonify(user=user_from_session()),201

@app.post("/api/login")
def login():
    d=request.get_json(force=True); con=db()
    try:
        with con.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE email=%s",(str(d.get("email","")).lower().strip(),)); u=cur.fetchone()
    finally: con.close()
    if not u or not check_password(str(d.get("password","")),u["password_hash"]): return jsonify(error="Email o password non corretti"),401
    session["user_id"]=u["id"]; return jsonify(user=user_from_session())

@app.post("/api/logout")
def logout(): session.clear(); return jsonify(ok=True)

@app.get("/api/listings")
def listings():
    q=request.args.get("q","").strip(); cat=request.args.get("category","").strip()
    sql="SELECT l.*,u.name seller,u.role seller_type, CASE WHEN u.show_phone THEN u.phone ELSE '' END AS seller_phone, CASE WHEN u.show_whatsapp THEN u.whatsapp ELSE '' END AS seller_whatsapp FROM listings l JOIN users u ON u.id=l.user_id WHERE l.status='active'"
    args=[]
    if q:
        sql += " AND (l.title ILIKE %s OR l.brand ILIKE %s OR l.model ILIKE %s OR l.oem_code ILIKE %s)"
        args += [f"%{q}%"]*4
    if cat: sql += " AND l.category=%s"; args.append(cat)
    sql += " ORDER BY l.created_at DESC"
    con=db()
    try:
        with con.cursor() as cur: cur.execute(sql,args); rows=cur.fetchall()
    finally: con.close()
    items=[]
    for r in rows:
        item=dict(r); item["images"]=json.loads(item.get("image_paths") or "[]")
        item["is_owner"]=(session.get("user_id")==item["user_id"]); items.append(item)
    return jsonify(items=items)

@app.post("/api/listings")
@login_required
def create_listing():
    d=request.form if request.form else request.get_json(force=True); u=user_from_session()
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
    try:
        with con.cursor() as cur:
            cur.execute("""INSERT INTO listings(user_id,title,brand,model,year,category,condition,price,city,description,oem_code,image_paths)
              VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
              (u["id"],d["title"],d["brand"],d["model"],d["year"],d["category"],d["condition"],price,d["city"],d.get("description",""),d.get("oem_code",""),json.dumps(saved)))
            item=cur.fetchone()
        con.commit()
    finally: con.close()
    return jsonify(item=dict(item)),201

@app.put("/api/listings/<int:listing_id>")
@login_required
def update_listing(listing_id):
    d=request.get_json(force=True); con=db()
    try:
        with con.cursor() as cur:
            cur.execute("SELECT * FROM listings WHERE id=%s",(listing_id,)); row=cur.fetchone()
            if not row: return jsonify(error="Annuncio non trovato"),404
            if row["user_id"] != session["user_id"]: return jsonify(error="Puoi modificare solo i tuoi annunci"),403
            fields=["title","brand","model","year","category","condition","price","city","description","oem_code"]
            values={k:d.get(k,row[k]) for k in fields}
            try: values["price"]=float(values["price"])
            except: return jsonify(error="Prezzo non valido"),400
            required=["title","brand","model","year","category","condition","city"]
            if any(not str(values[k]).strip() for k in required) or values["price"]<0: return jsonify(error="Controlla i campi obbligatori"),400
            cur.execute("UPDATE listings SET title=%s,brand=%s,model=%s,year=%s,category=%s,condition=%s,price=%s,city=%s,description=%s,oem_code=%s WHERE id=%s",
              tuple(values[k] for k in fields)+(listing_id,))
        con.commit()
    finally: con.close()
    return jsonify(ok=True)

@app.delete("/api/listings/<int:listing_id>")
@login_required
def delete_listing(listing_id):
    con=db()
    try:
        with con.cursor() as cur:
            cur.execute("SELECT user_id,image_paths FROM listings WHERE id=%s",(listing_id,)); row=cur.fetchone()
            if not row: return jsonify(error="Annuncio non trovato"),404
            if row["user_id"] != session["user_id"]: return jsonify(error="Puoi eliminare solo i tuoi annunci"),403
            for name in json.loads(row["image_paths"] or "[]"):
                try: os.remove(os.path.join(UPLOAD_DIR,os.path.basename(name)))
                except OSError: pass
            cur.execute("DELETE FROM favorites WHERE listing_id=%s",(listing_id,))
            cur.execute("DELETE FROM listings WHERE id=%s",(listing_id,))
        con.commit()
    finally: con.close()
    return jsonify(ok=True)

@app.get("/uploads/<path:filename>")
def uploaded_file(filename): return send_from_directory(UPLOAD_DIR, filename)

@app.post("/api/wanted")
@login_required
def wanted():
    d=request.get_json(force=True); desc=str(d.get("description","")).strip()
    if not desc: return jsonify(error="Descrivi il ricambio cercato"),400
    con=db()
    try:
        with con.cursor() as cur:
            cur.execute("INSERT INTO wanted(user_id,description,brand,model,year) VALUES(%s,%s,%s,%s,%s) RETURNING id",
              (session["user_id"],desc,d.get("brand",""),d.get("model",""),d.get("year",""))); new_id=cur.fetchone()["id"]
        con.commit()
    finally: con.close()
    return jsonify(id=new_id,ok=True),201

@app.get("/api/wanted")
def wanted_list():
    con = db()
    try:
        with con.cursor() as cur:
            cur.execute("""SELECT w.id,w.user_id,w.description,w.brand,w.model,w.year,w.created_at,
                                  u.name AS seeker,u.role AS seeker_type,u.city AS seeker_city,
                                  CASE WHEN u.show_phone THEN u.phone ELSE '' END AS seeker_phone,
                                  CASE WHEN u.show_whatsapp THEN u.whatsapp ELSE '' END AS seeker_whatsapp
                           FROM wanted w JOIN users u ON u.id=w.user_id
                           ORDER BY w.created_at DESC""")
            rows = cur.fetchall()
    finally:
        con.close()
    return jsonify(items=[dict(r) for r in rows])

@app.post("/api/messages")
@login_required
def message():
    d=request.get_json(force=True); body=str(d.get("body","")).strip()
    if not body: return jsonify(error="Messaggio vuoto"),400
    con=db()
    try:
        with con.cursor() as cur:
            cur.execute("SELECT user_id FROM listings WHERE id=%s",(d.get("listing_id"),)); listing=cur.fetchone()
            if not listing: return jsonify(error="Annuncio non trovato"),404
            if listing["user_id"]==session["user_id"]: return jsonify(error="Non puoi contattare te stesso"),400
            cur.execute("INSERT INTO messages(sender_id,receiver_id,listing_id,body) VALUES(%s,%s,%s,%s) RETURNING id",
              (session["user_id"],listing["user_id"],d["listing_id"],body)); new_id=cur.fetchone()["id"]
        con.commit()
    finally: con.close()
    return jsonify(id=new_id,ok=True),201

@app.get("/api/messages")
@login_required
def inbox():
    con=db()
    try:
        with con.cursor() as cur:
            cur.execute("""SELECT m.*,s.name sender,r.name receiver,l.title listing_title FROM messages m
              JOIN users s ON s.id=m.sender_id JOIN users r ON r.id=m.receiver_id LEFT JOIN listings l ON l.id=m.listing_id
              WHERE m.sender_id=%s OR m.receiver_id=%s ORDER BY m.created_at DESC""",(session["user_id"],session["user_id"]))
            rows=cur.fetchall()
    finally: con.close()
    return jsonify(items=[dict(r) for r in rows])

@app.post("/api/favorites/<int:listing_id>")
@login_required
def favorite(listing_id):
    con=db()
    try:
        with con.cursor() as cur:
            cur.execute("SELECT 1 FROM favorites WHERE user_id=%s AND listing_id=%s",(session["user_id"],listing_id)); exists=cur.fetchone()
            if exists: cur.execute("DELETE FROM favorites WHERE user_id=%s AND listing_id=%s",(session["user_id"],listing_id)); saved=False
            else: cur.execute("INSERT INTO favorites(user_id,listing_id) VALUES(%s,%s) ON CONFLICT DO NOTHING",(session["user_id"],listing_id)); saved=True
        con.commit()
    finally: con.close()
    return jsonify(saved=saved)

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
    try:
        with con.cursor() as cur:
            for row in reader:
                try: price=float(row["price"])
                except: continue
                cur.execute("""INSERT INTO listings(user_id,title,brand,model,year,category,condition,price,city,description,oem_code)
                  VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(u["id"],row["title"],row["brand"],row["model"],row["year"],row["category"],row["condition"],price,row["city"],row.get("description",""),row.get("oem_code",""))); count+=1
        con.commit()
    finally: con.close()
    return jsonify(imported=count)

if __name__=="__main__":
    init_db()
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT",5000)), debug=False)
