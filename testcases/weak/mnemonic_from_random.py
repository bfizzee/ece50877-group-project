import random

from mnemonic import Mnemonic


def new_phrase():
    entropy = random.randbytes(16)
    return Mnemonic("english").to_mnemonic(entropy)
