import random

import ecdsa


def new_signer():
    exponent = random.randint(1, 2**255)
    return ecdsa.SigningKey.from_secret_exponent(exponent, curve=ecdsa.SECP256k1)
