import secrets


def make_key():
    return secrets.token_bytes(32)
