import json
from flask import Flask, render_template, request, redirect, session
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from crypto_utils import (
    aes_encrypt, rsa_encrypt_key, aes_decrypt, rsa_decrypt_key,
    generate_voter_id, sign_data, verify_signature
)

app = Flask(__name__)
app.secret_key = "secret123"

# Load keys
with open("keys/public.pem", "rb") as f:
    public_key = RSA.import_key(f.read())

with open("keys/private.pem", "rb") as f:
    private_key = RSA.import_key(f.read())

def is_key_safe():
    try:
        with open("key_status.json", "r") as f:
            status = json.load(f)
            return status.get("status") == "safe"
    except:
        return False

# 🗳️ Voting Page
@app.route("/")
def index():
    return render_template("index.html")


# 🔐 Admin Login
@app.route("/admin", methods=["GET", "POST"])
def admin():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        if username == "admin" and password == "1234":
            session["admin"] = True
            return redirect("/results")
        else:
            return "Invalid credentials"

    return render_template("login.html")

@app.route("/logout")
def logout():
    session.pop("admin", None)
    return redirect("/")

# 🔐 Submit Vote
@app.route("/vote", methods=["POST"])
def vote():
    if not is_key_safe():
      return render_template("error.html", msg="⚠️ Security Alert: Private key compromised. Voting stopped.")
    name = request.form["name"]
    father = request.form["father"]
    dob = request.form["dob"]
    candidate = request.form["candidate"]

    voter_id = generate_voter_id(name, father, dob)

    try:
        with open("votes.json", "r") as f:
            votes = json.load(f)
    except:
        votes = []

    # 🚫 Prevent duplicate voting
    for v in votes:
        if v.get("voter_id") == voter_id:
            return render_template("already_voted.html")

    aes_key = get_random_bytes(16)

    # 🔐 Encrypt vote
    enc_vote = aes_encrypt(candidate, aes_key)
    enc_key = rsa_encrypt_key(aes_key, public_key)

    # ✍️ Digital Signature
    signature = sign_data(candidate, private_key)

    data = {
        "voter_id": voter_id,
        "encrypted_vote": enc_vote,
        "encrypted_key": enc_key,
        "signature": signature
    }

    votes.append(data)

    with open("votes.json", "w") as f:
        json.dump(votes, f, indent=4)

    return render_template("success.html")


# 🔓 Admin Results
@app.route("/results")
def results():
    if not session.get("admin"):
        return redirect("/admin")
    if not is_key_safe():
        return render_template("error.html", msg="⚠️ Private key leaked! Results access blocked.")
    try:
        with open("votes.json", "r") as f:
            votes = json.load(f)
    except:
        votes = []

    results = {}

    logs = []

    for v in votes:
        try:
            aes_key = rsa_decrypt_key(v["encrypted_key"], private_key)
            vote = aes_decrypt(v["encrypted_vote"], aes_key)

            if "signature" not in v:
                logs.append("⚠️ Missing signature → possible tampering")
                continue

            if not verify_signature(vote, v["signature"], public_key):
                logs.append("❌ Signature verification failed → attack detected")
                continue

            logs.append("✅ Vote verified and counted")
            results[vote] = results.get(vote, 0) + 1

        except:
            logs.append("💥 Decryption failed → data tampered")

    return render_template("result.html", results=results, logs=logs)

@app.route("/hack")
def hack():
    try:
        with open("votes.json", "r") as f:
            votes = json.load(f)
    except:
        votes = []

    return render_template("hack.html", votes=votes)

@app.route("/tamper")
def tamper():
    with open("votes.json", "r") as f:
        votes = json.load(f)

    if len(votes) > 0:
        # 🛠 Modify first vote
        votes[0]["encrypted_vote"]["ciphertext"] = "AAAA"

    with open("votes.json", "w") as f:
        json.dump(votes, f, indent=4)

    return redirect("/hack")

@app.route("/leak_key")
def leak_key():
    with open("key_status.json", "w") as f:
        json.dump({"status": "leaked"}, f)

    return "⚠️ Private key leak simulated!"

@app.route("/reset_key")
def reset_key():
    with open("key_status.json", "w") as f:
        json.dump({"status": "safe"}, f)

    return "✅ System restored. Key is safe."

if __name__ == "__main__":
    app.run(debug=True)