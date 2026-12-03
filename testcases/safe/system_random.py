import random


def make_key():
    return random.SystemRandom().getrandbits(256)
