import hashlib
import time


def make_key():
    return hashlib.sha256(str(time.time()).encode()).digest()
