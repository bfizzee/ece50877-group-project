import random
import secrets
from random import SystemRandom, randint

# ruleid: python-insecure-random-stdlib
random.random()
# ruleid: python-insecure-random-stdlib
randint(1, 10)
# ruleid: python-insecure-random-stdlib
random.seed(1234)
# ruleid: python-insecure-random-stdlib
random.Random(42)

# safe: should not be flagged
random.SystemRandom()
# safe: should not be flagged
random.SystemRandom().randint(1, 10)
# safe: should not be flagged
SystemRandom().choice("abc")
# safe: should not be flagged
secrets.token_bytes(32)
