import random
import time


def generate_wallet():
    rng = random.Random(int(time.time()))
    return rng.getrandbits(256).to_bytes(32, "big")
