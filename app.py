from flask import Flask, request, jsonify
from flask_cors import CORS
import jwt
import datetime
import sqlite3
import os

app = Flask(__name__)
CORS(app)
# Secret key for JWT
app.config["SECRET_KEY"] = "AAVA_SECRET_KEY_123"

# Database setup
DATABASE = "aava.db"

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initialize database tables"""
    if not os.path.exists(DATABASE):
        conn = get_db()
        cursor = conn.cursor()
        
        # Users table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Address claims table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS address_claims (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_email TEXT NOT NULL,
                name TEXT,
                line1 TEXT,
                line2 TEXT,
                locality TEXT,
                city TEXT,
                state TEXT,
                pincode TEXT,
                purpose TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_email) REFERENCES users(email)
            )
        ''')
        
        # Consent tokens table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS consent_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_email TEXT NOT NULL,
                token TEXT UNIQUE NOT NULL,
                scope TEXT,
                expiry TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_email) REFERENCES users(email)
            )
        ''')
        
        # VAT tokens table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS vat_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_email TEXT NOT NULL,
                token TEXT UNIQUE NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_email) REFERENCES users(email)
            )
        ''')
        
        conn.commit()
        conn.close()
        print("Database initialized successfully!")

# Initialize database on startup
init_db()

# -----------------------------
# SIGNUP
# -----------------------------
@app.route("/signup", methods=["POST"])
def signup():
    data = request.json
    email = data.get("email")
    password = data.get("password")

    if not email or not password:
        return jsonify({"error": "Email and password required"}), 400

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('INSERT INTO users (email, password) VALUES (?, ?)', (email, password))
        conn.commit()
        conn.close()
        return jsonify({"message": "Signup successful"})
    except sqlite3.IntegrityError:
        return jsonify({"error": "User already exists"}), 400


# -----------------------------
# LOGIN
# -----------------------------
@app.route("/login", methods=["POST"])
def login():
    data = request.json
    email = data.get("email")
    password = data.get("password")

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE email = ? AND password = ?', (email, password))
    user = cursor.fetchone()
    conn.close()

    if not user:
        return jsonify({"error": "Invalid email or password"}), 401

    return jsonify({"message": "Login successful"})


# -----------------------------
# ADDRESS CLAIM SUBMISSION
# -----------------------------
@app.route("/submit_address", methods=["POST"])
def submit_address():
    data = request.json
    user = data.get("user")

    if not user:
        return jsonify({"error": "User email required"}), 400

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO address_claims (user_email, name, line1, line2, locality, city, state, pincode, purpose)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (user, data.get("name"), data.get("line1"), data.get("line2"), 
              data.get("locality"), data.get("city"), data.get("state"), 
              data.get("pincode"), data.get("purpose")))
        conn.commit()
        conn.close()
        return jsonify({"message": "Address claim submitted"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# -----------------------------
# GENERATE CONSENT TOKEN
# -----------------------------
@app.route("/consent", methods=["POST"])
def consent():
    data = request.json
    user = data.get("user")
    scope = data.get("scope")
    validity = int(data.get("validity", 3600))

    if not user or not scope:
        return jsonify({"error": "User and scope required"}), 400

    expiry = datetime.datetime.utcnow() + datetime.timedelta(seconds=validity)

    token = jwt.encode(
        {"user": user, "scope": scope, "exp": expiry},
        app.config["SECRET_KEY"],
        algorithm="HS256"
    )

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('INSERT INTO consent_tokens (user_email, token, scope, expiry) VALUES (?, ?, ?, ?)',
                      (user, token, scope, expiry))
        conn.commit()
        conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    return jsonify({"consent_token": token})


# -----------------------------
# VALIDATE ADDRESS
# -----------------------------
@app.route("/validate", methods=["POST"])
def validate_address():
    data = request.json
    user = data.get("user")

    if not user:
        return jsonify({"error": "User email required"}), 400

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM address_claims WHERE user_email = ? ORDER BY created_at DESC LIMIT 1', (user,))
    address = cursor.fetchone()
    conn.close()

    if not address:
        return jsonify({"error": "No address found"}), 404

    # Basic validation rule (example)
    pincode = address['pincode'] if address['pincode'] else ""
    if len(str(pincode)) != 6:
        return jsonify({"status": "failed", "reason": "Invalid pincode"})

    return jsonify({
        "status": "verified",
        "address": {
            "name": address['name'],
            "line1": address['line1'],
            "line2": address['line2'],
            "locality": address['locality'],
            "city": address['city'],
            "state": address['state'],
            "pincode": address['pincode']
        }
    })


# -----------------------------
# GENERATE VERIFIED ADDRESS TOKEN (VAT)
# -----------------------------
@app.route("/vat", methods=["POST"])
def vat():
    data = request.json
    user = data.get("user")

    if not user:
        return jsonify({"error": "User email required"}), 400

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM address_claims WHERE user_email = ? ORDER BY created_at DESC LIMIT 1', (user,))
    address = cursor.fetchone()
    conn.close()

    if not address:
        return jsonify({"error": "No verified address"}), 404

    address_data = {
        "name": address['name'],
        "line1": address['line1'],
        "line2": address['line2'],
        "locality": address['locality'],
        "city": address['city'],
        "state": address['state'],
        "pincode": address['pincode']
    }

    vat_token = jwt.encode(
        {"user": user, "verified_address": address_data},
        app.config["SECRET_KEY"],
        algorithm="HS256"
    )

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('INSERT INTO vat_tokens (user_email, token) VALUES (?, ?)', (user, vat_token))
        conn.commit()
        conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    return jsonify({"vat_token": vat_token})


# -----------------------------
# START FLASK SERVER
# -----------------------------
@app.route("/")
def index():
    # Serve the frontend index file so the app can be opened at http://localhost:5000
    from flask import send_file
    return send_file("index.html")

if __name__ == "__main__":
    app.run(debug=True)
