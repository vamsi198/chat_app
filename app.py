# --- MUST BE FIRST for Flask‑SocketIO with eventlet ---
import eventlet
eventlet.monkey_patch()  # ensure green sockets/locks before any other imports [1]

import os
import secrets
from datetime import datetime
from pathlib import Path

from flask import (
    Flask, render_template, request, redirect, url_for, flash,
    send_from_directory, abort, jsonify
)
from flask_socketio import SocketIO, join_room, leave_room, emit
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user, login_required,
    logout_user, current_user
)

# -----------------------
# Config
# -----------------------
BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "pdf", "txt", "csv", "zip", "docx", "pptx", "mp4", "mp3"}
MAX_CONTENT_LENGTH_MB = 50

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-" + secrets.token_hex(16))  # [2]
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", "sqlite:///" + str(BASE_DIR / "app.db"))  # [2]
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False  # [2]
app.config["UPLOAD_FOLDER"] = str(UPLOAD_DIR)  # [2]
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH_MB * 1024 * 1024  # [2]

# Engine options: disable pooling for SQLite under eventlet; keep healthy pool for server DBs. [1]
if app.config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite"):
    from sqlalchemy.pool import NullPool
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
        "connect_args": {"check_same_thread": False},
        "poolclass": NullPool,
    }  # [1]
else:
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
        "pool_pre_ping": True,
        "pool_recycle": 280,
    }  # [1]

# Flask‑SocketIO (Gunicorn will use eventlet worker in production). [1]
socketio = SocketIO(app, cors_allowed_origins="*")  # [1]

db = SQLAlchemy(app)  # [2]
login_manager = LoginManager(app)  # [2]
login_manager.login_view = "auth"  # [2]

# -----------------------
# Models
# -----------------------
class Connection(db.Model):
    __tablename__ = "connections"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    peer_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    __table_args__ = (db.UniqueConstraint("user_id", "peer_id", name="uix_undirected_pair"),)  # [2]

class ConnectionRequest(db.Model):
    __tablename__ = "connection_requests"
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    receiver_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    status = db.Column(db.String(16), default="pending")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)  # [2]

class Message(db.Model):
    __tablename__ = "messages"
    id = db.Column(db.Integer, primary_key=True)
    convo_key = db.Column(db.String(64), index=True)  # dm:<min_id>:<max_id>
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    receiver_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    text = db.Column(db.Text, nullable=True)
    media_path = db.Column(db.String(255), nullable=True)
    media_type = db.Column(db.String(32), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    delivered = db.Column(db.Boolean, default=False)
    read = db.Column(db.Boolean, default=False)  # [2]

class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    avatar = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)  # [2]

    def set_password(self, pw: str):
        self.password_hash = generate_password_hash(pw)  # [2]

    def check_password(self, pw: str) -> bool:
        return check_password_hash(self.password_hash, pw)  # [2]

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))  # [2]

# -----------------------
# Helpers
# -----------------------
def allowed_file(filename: str) -> bool:
    if not filename:
        return False
    parts = filename.rsplit(".", 1)
    if len(parts) != 2 or not parts[3]:
        return False
    ext = parts[3].lower()
    return ext in ALLOWED_EXTENSIONS  # [2]

def undirected_pair(a: int, b: int):
    return (a, b) if a < b else (b, a)  # [2]

def dm_room_for(a: int, b: int) -> str:
    x, y = undirected_pair(a, b)
    return f"dm:{x}:{y}"  # [2]

def media_type_for_ext(ext: str) -> str:
    ext = ext.lower()
    if ext in {"png", "jpg", "jpeg", "gif"}:
        return "image"
    if ext in {"mp4"}:
        return "video"
    if ext in {"mp3"}:
        return "audio"
    return "file"  # [2]

online = {}  # user_id -> set(sids) [2]

# -----------------------
# Routes (Pages)
# -----------------------
@app.route("/")
@login_required
def index():
    pairs = Connection.query.filter(
        (Connection.user_id == current_user.id) | (Connection.peer_id == current_user.id)
    ).order_by(Connection.created_at.desc()).all()  # [2]
    peers = []
    for c in pairs:
        other_id = c.peer_id if c.user_id == current_user.id else c.user_id
        peer = User.query.get(other_id)
        if peer:
            peers.append(peer)  # [2]
    incoming_reqs = ConnectionRequest.query.filter_by(
        receiver_id=current_user.id, status="pending"
    ).order_by(ConnectionRequest.created_at.desc()).all()  # [2]
    sender_map = {r.id: User.query.get(r.sender_id) for r in incoming_reqs}
    return render_template("connections.html", peers=peers, incoming_reqs=incoming_reqs, sender_map=sender_map)  # [2]

@app.route("/auth", methods=["GET", "POST"])
def auth():
    if request.method == "POST":
        action = request.form.get("action")
        if action == "register":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if not name or not email or not password:
                flash("All fields are required.", "error")
                return redirect(url_for("auth"))  # [2]
            if User.query.filter_by(email=email).first():
                flash("Email already registered.", "error")
                return redirect(url_for("auth"))  # [2]
            u = User(name=name, email=email)
            u.set_password(password)
            db.session.add(u)
            db.session.commit()
            login_user(u)
            return redirect(url_for("index"))  # [2]
        elif action == "login":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            u = User.query.filter_by(email=email).first()
            if not u or not u.check_password(password):
                flash("Invalid credentials.", "error")
                return redirect(url_for("auth"))  # [2]
            login_user(u)
            return redirect(url_for("index"))  # [2]
    if current_user.is_authenticated:
        return redirect(url_for("index"))  # [2]
    return render_template("auth.html")  # [2]

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("auth"))  # [2]

@app.route("/directory")
@login_required
def directory():
    users = User.query.filter(User.id != current_user.id).order_by(User.name.asc()).all()
    conn_pairs = Connection.query.filter(
        (Connection.user_id == current_user.id) | (Connection.peer_id == current_user.id)
    ).all()  # [2]
    connected_ids = set([c.peer_id if c.user_id == current_user.id else c.user_id for c in conn_pairs])
    outgoing = ConnectionRequest.query.filter_by(sender_id=current_user.id, status="pending").all()
    outgoing_ids = {r.receiver_id for r in outgoing}
    incoming = ConnectionRequest.query.filter_by(receiver_id=current_user.id, status="pending").all()
    incoming_ids = {r.sender_id for r in incoming}
    enriched = []
    for u in users:
        if u.id in connected_ids:
            status = "connected"
        elif u.id in outgoing_ids:
            status = "outgoing"
        elif u.id in incoming_ids:
            status = "incoming"
        else:
            status = "none"
        enriched.append((u, status))  # [2]
    return render_template("directory.html", users=enriched)  # [2]

@app.route("/chat/<int:peer_id>")
@login_required
def chat(peer_id: int):
    peer = User.query.get_or_404(peer_id)
    a, b = undirected_pair(current_user.id, peer.id)
    conn = Connection.query.filter_by(user_id=a, peer_id=b).first()
    if not conn:
        flash("Not connected. Send a connection request first.", "error")
        return redirect(url_for("directory"))  # [2]
    room = dm_room_for(current_user.id, peer.id)
    msgs = Message.query.filter_by(convo_key=room).order_by(Message.created_at.asc()).limit(200).all()
    return render_template("chat.html", peer=peer, room=room, messages=msgs)  # [2]

# -----------------------
# Connection management
# -----------------------
@app.route("/connections/request/<int:uid>", methods=["POST"])
@login_required
def send_request(uid: int):
    if uid == current_user.id:
        abort(400)
    _ = User.query.get_or_404(uid)
    a, b = undirected_pair(current_user.id, uid)
    if Connection.query.filter_by(user_id=a, peer_id=b).first():
        flash("Already connected.", "info")
        return redirect(url_for("directory"))  # [2]
    existing = ConnectionRequest.query.filter(
        ((ConnectionRequest.sender_id == current_user.id) & (ConnectionRequest.receiver_id == uid)) |
        ((ConnectionRequest.sender_id == uid) & (ConnectionRequest.receiver_id == current_user.id))
    ).filter(ConnectionRequest.status == "pending").first()
    if existing:
        flash("A pending request already exists.", "info")
        return redirect(url_for("directory"))  # [2]
    r = ConnectionRequest(sender_id=current_user.id, receiver_id=uid, status="pending")
    db.session.add(r)
    db.session.commit()
    socketio.emit("connection_request", {
        "from_id": current_user.id,
        "from_name": current_user.name
    }, to=f"user:{uid}")
    flash("Request sent.", "success")
    return redirect(url_for("directory"))  # [1][2]

@app.route("/connections/respond/<int:req_id>", methods=["POST"])
@login_required
def respond_request(req_id: int):
    action = request.form.get("action")
    r = ConnectionRequest.query.get_or_404(req_id)
    if r.receiver_id != current_user.id:
        abort(403)
    if r.status != "pending":
        flash("Request already handled.", "info")
        return redirect(url_for("index"))  # [2]
    if action == "accept":
        r.status = "accepted"
        a, b = undirected_pair(r.sender_id, r.receiver_id)
        if not Connection.query.filter_by(user_id=a, peer_id=b).first():
            db.session.add(Connection(user_id=a, peer_id=b))
        db.session.commit()
        socketio.emit("connection_update", {"status": "accepted", "peer_id": r.sender_id}, to=f"user:{r.receiver_id}")
        socketio.emit("connection_update", {"status": "accepted", "peer_id": r.receiver_id}, to=f"user:{r.sender_id}")
        flash("Connection accepted.", "success")
    else:
        r.status = "rejected"
        db.session.commit()
        socketio.emit("connection_update", {"status": "rejected", "peer_id": r.sender_id}, to=f"user:{r.receiver_id}")
        flash("Connection rejected.", "info")
    return redirect(url_for("index"))  # [1][2]

# -----------------------
# Uploads and media
# -----------------------
@app.route("/upload_message_media/<int:peer_id>", methods=["POST"])
@login_required
def upload_message_media(peer_id: int):
    _ = User.query.get_or_404(peer_id)
    a, b = undirected_pair(current_user.id, peer_id)
    if not Connection.query.filter_by(user_id=a, peer_id=b).first():
        return jsonify({"ok": False, "error": "Not connected"}), 403  # [2]

    f = request.files.get("file")
    if f is None:
        return jsonify({"ok": False, "error": "No file part"}), 400
    if not f.filename or f.filename.strip() == "":
        return jsonify({"ok": False, "error": "No selected file"}), 400  # [2]

    safe_name = secure_filename(f.filename)
    if not safe_name:
        return jsonify({"ok": False, "error": "Invalid filename"}), 400
    if not allowed_file(safe_name):
        return jsonify({"ok": False, "error": "File type not allowed"}), 400  # [2]

    base, ext = os.path.splitext(safe_name)
    ext_only = ext[1:].lower() if ext.startswith(".") and len(ext) > 1 else ""
    if not ext_only:
        return jsonify({"ok": False, "error": "Missing file extension"}), 400  # [2]

    final_name = safe_name
    save_path = UPLOAD_DIR / final_name
    counter = 1
    while save_path.exists():
        final_name = f"{base}_{counter}{ext}"
        save_path = UPLOAD_DIR / final_name
        counter += 1  # [2]

    try:
        f.save(save_path)
    except Exception as e:
        return jsonify({"ok": False, "error": f"Save failed: {e}"}), 500  # [2]

    mtype = media_type_for_ext(ext_only)
    return jsonify({"ok": True, "filename": final_name, "media_type": mtype}), 200  # [2]

@app.route("/media/<path:filename>")
@login_required
def media(filename):
    msg = Message.query.filter_by(media_path=filename).first()
    if not msg:
        abort(404)
    if msg.sender_id != current_user.id and msg.receiver_id != current_user.id:
        abort(403)
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename, as_attachment=False)  # [2]

# -----------------------
# Socket.IO events
# -----------------------
@socketio.on("connect")
def on_connect():
    if current_user.is_authenticated:
        online.setdefault(current_user.id, set()).add(request.sid)
        join_room(f"user:{current_user.id}")
        emit("presence", {"user_id": current_user.id, "status": "online"}, to=f"user:{current_user.id}")  # [1]

@socketio.on("disconnect")
def on_disconnect():
    if current_user.is_authenticated:
        sids = online.get(current_user.id, set())
        sids.discard(request.sid)
        if not sids:
            online.pop(current_user.id, None)
            emit("presence", {"user_id": current_user.id, "status": "offline"}, to=f"user:{current_user.id}")  # [1]

@socketio.on("join_chat")
@login_required
def on_join_chat(data):
    room = data.get("room")
    peer_id = data.get("peer_id")
    peer = User.query.get(peer_id)
    if not peer:
        return
    a, b = undirected_pair(current_user.id, peer_id)
    if not Connection.query.filter_by(user_id=a, peer_id=b).first():
        return
    expected = dm_room_for(current_user.id, peer_id)
    if room != expected:
        return
    join_room(room)
    emit("system", {"text": f"{current_user.name} joined the chat."}, to=room)  # [1]

@socketio.on("leave_chat")
@login_required
def on_leave_chat(data):
    room = data.get("room")
    leave_room(room)
    emit("system", {"text": f"{current_user.name} left the chat."}, to=room)  # [1]

@socketio.on("typing")
@login_required
def on_typing(data):
    room = data.get("room")
    emit("typing", {"user_id": current_user.id, "name": current_user.name}, to=room, include_self=False)  # [1]

@socketio.on("read_receipt")
@login_required
def on_read_receipt(data):
    ids = data.get("message_ids", [])
    if ids:
        Message.query.filter(Message.id.in_(ids)).update({"read": True}, synchronize_session=False)
        db.session.commit()  # [2]

@socketio.on("send_message")
@login_required
def on_send_message(data):
    peer_id = int(data.get("peer_id"))
    text = (data.get("text") or "").strip()
    media_filename = data.get("media_filename")
    media_type = data.get("media_type")

    a, b = undirected_pair(current_user.id, peer_id)
    if not Connection.query.filter_by(user_id=a, peer_id=b).first():
        return  # [2]

    room = dm_room_for(current_user.id, peer_id)
    msg = Message(
        convo_key=room,
        sender_id=current_user.id,
        receiver_id=peer_id,
        text=text if text else None,
        media_path=media_filename if media_filename else None,
        media_type=media_type if media_filename else None,
        delivered=True,
        read=False,
    )
    db.session.add(msg)
    db.session.commit()  # [2]

    payload = {
        "id": msg.id,
        "sender_id": msg.sender_id,
        "receiver_id": msg.receiver_id,
        "text": msg.text,
        "media_path": msg.media_path,
        "media_type": msg.media_type,
        "created_at": msg.created_at.isoformat(),
    }
    emit("message", payload, to=room)  # [1]

# -----------------------
# App startup: create tables
# -----------------------
with app.app_context():
    db.create_all()  # [2]

# -----------------------
# Local development entry point
# -----------------------
if __name__ == "__main__":
    # In production, run via: gunicorn -k eventlet -w 1 app:app (Render/Heroku Start Command). [1][2]
    socketio.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)  # [1]
