import hashlib
import os


def make_key():
    return hashlib.sha256(os.urandom(32)).digest()
