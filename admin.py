import json
from Crypto.PublicKey import RSA
from crypto_utils import aes_decrypt, rsa_decrypt_key

# Load private key
with open("keys/private.pem", "rb") as f:
    private_key = RSA.import_key(f.read())

# Load votes
with open("votes.json", "r") as f:
    votes = json.load(f)

results = {}

for v in votes:
    # Decrypt AES key
    aes_key = rsa_decrypt_key(v["encrypted_key"], private_key)

    # Decrypt vote
    vote = aes_decrypt(v["encrypted_vote"], aes_key)

    # Count
    if vote in results:
        results[vote] += 1
    else:
        results[vote] = 1

print("\nFinal Vote Count:")
for candidate, count in results.items():
    print(candidate, ":", count)