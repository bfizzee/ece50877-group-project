import hashlib
import time


def make_key():
    now = str(time.time()).encode()
    return hashlib.sha256(now).digest()
