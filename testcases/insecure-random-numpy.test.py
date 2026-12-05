import numpy as np
from numpy import random as npr

# ruleid: python-insecure-random-numpy
np.random.randint(0, 10)
# ruleid: python-insecure-random-numpy
npr.choice([1, 2, 3])
# ruleid: python-insecure-random-numpy
np.random.default_rng()

# safe: should not be flagged
np.array([1, 2, 3])
