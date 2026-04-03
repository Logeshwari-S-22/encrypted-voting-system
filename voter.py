import json
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from crypto_utils import aes_encrypt, rsa_encrypt_key

# Load public key
with open("keys/public.pem", "rb") as f:
    public_key = RSA.import_key(f.read())

# Simulated vote
vote = input("Enter candidate (A/B/C): ")

# Generate AES key
aes_key = get_random_bytes(16)

# Encrypt vote
enc_vote = aes_encrypt(vote, aes_key)

# Encrypt AES key using RSA
enc_key = rsa_encrypt_key(aes_key, public_key)

# Store data
data = {
    "encrypted_vote": enc_vote,
    "encrypted_key": enc_key
}

try:
    with open("votes.json", "r") as f:
        votes = json.load(f)
except:
    votes = []

votes.append(data)

with open("votes.json", "w") as f:
    json.dump(votes, f, indent=4)

print("Vote securely stored!")