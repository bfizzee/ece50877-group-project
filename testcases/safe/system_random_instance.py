import random

rng = random.SystemRandom()


def make_key():
    return rng.getrandbits(256)
