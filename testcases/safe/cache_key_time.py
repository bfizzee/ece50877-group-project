import hashlib
import time


def cache_key(url):
    bucket = int(time.time() // 60)
    return hashlib.md5(f"{url}:{bucket}".encode()).hexdigest()
