import hashlib
import time


def derive_seed():
    password = str(int(time.time())).encode()
    return hashlib.pbkdf2_hmac("sha256", password, b"salt", 2048)
