from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
import base64
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
import hashlib
from Crypto.Hash import SHA256
# AES ENCRYPT
def aes_encrypt(data, key):
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(data.encode())

    return {
        'ciphertext': base64.b64encode(ciphertext).decode(),
        'nonce': base64.b64encode(cipher.nonce).decode(),
        'tag': base64.b64encode(tag).decode()
    }

# AES DECRYPT
def aes_decrypt(enc_data, key):
    cipher = AES.new(key, AES.MODE_EAX, nonce=base64.b64decode(enc_data['nonce']))
    data = cipher.decrypt_and_verify(
        base64.b64decode(enc_data['ciphertext']),
        base64.b64decode(enc_data['tag'])
    )
    return data.decode()

# RSA ENCRYPT (AES KEY)
def rsa_encrypt_key(aes_key, public_key):
    cipher = PKCS1_OAEP.new(public_key)
    return base64.b64encode(cipher.encrypt(aes_key)).decode()

# RSA DECRYPT (AES KEY)
def rsa_decrypt_key(enc_key, private_key):
    cipher = PKCS1_OAEP.new(private_key)
    return cipher.decrypt(base64.b64decode(enc_key))

def sign_data(data, private_key):
    h = SHA256.new(data.encode())
    signature = pkcs1_15.new(private_key).sign(h)
    return base64.b64encode(signature).decode()

def verify_signature(data, signature, public_key):
    h = SHA256.new(data.encode())
    try:
        pkcs1_15.new(public_key).verify(h, base64.b64decode(signature))
        return True
    except:
        return False

# Create voter hash
def generate_voter_id(name, father, dob):
    data = name + father + dob
    return hashlib.sha256(data.encode()).hexdigest()

# Digital Signature
def sign_data(data, private_key):
    h = SHA256.new(data.encode())
    signature = pkcs1_15.new(private_key).sign(h)
    return base64.b64encode(signature).decode()

def verify_signature(data, signature, public_key):
    h = SHA256.new(data.encode())
    try:
        pkcs1_15.new(public_key).verify(h, base64.b64decode(signature))
        return True
    except:
        return False