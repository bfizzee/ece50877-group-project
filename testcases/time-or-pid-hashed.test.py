import hashlib
import os
import time

# ruleid: python-time-or-pid-hashed
hashlib.sha256(str(time.time()).encode())
# ruleid: python-time-or-pid-hashed
hashlib.md5(str(time.time_ns()).encode())
# ruleid: python-time-or-pid-hashed
hashlib.sha1(str(os.getpid()).encode())
# ruleid: python-time-or-pid-hashed
hashlib.sha256(f"{os.getpid()}-{time.time()}".encode())
# todoruleid: python-time-or-pid-hashed
hashlib.new("sha256", str(time.time()).encode())

# safe: should not be flagged
hashlib.sha256(b"constant")
# safe: should not be flagged
hashlib.sha256(os.urandom(32))
# safe: should not be flagged
time.time()
