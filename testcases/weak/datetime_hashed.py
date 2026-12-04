import datetime
import hashlib


def make_private_key():
    stamp = str(datetime.datetime.now()).encode()
    return hashlib.sha256(stamp).digest()
