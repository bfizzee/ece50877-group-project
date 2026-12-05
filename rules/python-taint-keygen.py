# Deliberately weak test cases. Never use for real keys.
import datetime
import hashlib
import os
import random
import secrets
import time
from random import getrandbits
 
import ecdsa
import numpy as np
from mnemonic import Mnemonic
 
 
def make_key_datetime():
    stamp = str(datetime.datetime.now()).encode()
    # ruleid: python-weak-entropy-to-key
    return hashlib.sha256(stamp).digest()
 
 
def new_signer():
    exponent = random.randint(1, 2**255)
    # ruleid: python-weak-entropy-to-key
    return ecdsa.SigningKey.from_secret_exponent(exponent, curve=ecdsa.SECP256k1)
 
 
def make_key_from_import():
    # ruleid: python-weak-entropy-to-key
    return getrandbits(256)
 
 
def make_key_hashed_time():
    # ruleid: python-weak-entropy-to-key
    return hashlib.sha256(str(time.time()).encode()).digest()
 
 
def new_phrase():
    # ruleid: python-weak-entropy-to-key
    entropy = random.randbytes(16)
    # ruleid: python-weak-entropy-to-key
    return Mnemonic("english").to_mnemonic(entropy)
 
 
def make_key_numpy():
    # ruleid: python-weak-entropy-to-key
    return np.random.bytes(32)
 
 
def derive_seed():
    password = str(int(time.time())).encode()
    # ruleid: python-weak-entropy-to-key
    return hashlib.pbkdf2_hmac("sha256", password, b"salt", 2048)
 
 
def generate_wallet():
    rng = random.Random(int(time.time()))
    # ruleid: python-weak-entropy-to-key
    return rng.getrandbits(256).to_bytes(32, "big")
 
 
def make_key_time_seeded():
    random.seed(int(time.time()))
    # ruleid: python-weak-entropy-to-key
    return random.getrandbits(256).to_bytes(32, "big")
 
 
def make_key_time_variable():
    now = str(time.time()).encode()
    # ruleid: python-weak-entropy-to-key
    return hashlib.sha256(now).digest()
 
 
def mine_words(randombits=random.getrandbits):
    # todoruleid: python-weak-entropy-to-key
    entropy = randombits(128)
    return entropy
 
 
def cache_key(url):
    bucket = int(time.time() // 60)
    # todook: python-weak-entropy-to-key
    return hashlib.md5(f"{url}:{bucket}".encode()).hexdigest()
 
 
def roll_dice():
    # ok: python-weak-entropy-to-key
    return random.randint(1, 6)
 
 
def make_key_secrets():
    # ok: python-weak-entropy-to-key
    return secrets.token_bytes(32)
 
 
def shuffle_playlist(songs):
    # ok: python-weak-entropy-to-key
    random.shuffle(songs)
 
 
def make_key_system_random():
    # ok: python-weak-entropy-to-key
    return random.SystemRandom().getrandbits(256)
 
 
system_rng = random.SystemRandom()
 
 
def make_key_system_instance():
    # ok: python-weak-entropy-to-key
    return system_rng.getrandbits(256)
 
 
def log(message):
    # ok: python-weak-entropy-to-key
    print(f"[{time.time():.0f}] {message}")
 
 
def make_key_urandom():
    # ok: python-weak-entropy-to-key
    return hashlib.sha256(os.urandom(32)).digest()
 