# Deliberately weak test case. Never use for real keys.
import random
import time


def make_key():
    random.seed(int(time.time()))
    return random.getrandbits(256).to_bytes(32, "big")
