"""Authentic raw-byte collector for actual PyCrypto (2.6 / 2.6.1).

Python 3.8 compatible. Supports two modes:
  - atfork (default): Models a standard prefork server worker pool (batches of forked
    worker processes spawned together, each calling the documented `Crypto.Random.atfork()`
    immediately after `os.fork()` and reading its NIST stream via `rng.read()`).
    Exercises the real CVE-2013-1445 code path (vulnerable in PyCrypto 2.6, fixed in 2.6.1).
  - stream: Single-process continuous `Crypto.Random.new().read()`.

Usage: <venv>/bin/python collect_pycrypto.py <nbytes> [mode] [bytes_per_stream]
"""
import os
import sys

from Crypto import Random


def read_exact_fd(fd, nbytes):
    chunks = []
    left = nbytes
    while left > 0:
        data = os.read(fd, min(65536, left))
        if not data:
            raise RuntimeError("forked child closed pipe %d bytes early" % left)
        chunks.append(data)
        left -= len(data)
    return b"".join(chunks)


def collect_stream(nbytes):
    rng = Random.new()
    out = sys.stdout.buffer
    left = nbytes
    while left > 0:
        chunk = rng.read(min(65536, left))
        out.write(chunk)
        left -= len(chunk)
    out.flush()


def collect_atfork(nbytes, bytes_per_stream, pool_size=25):
    rng = Random.new()
    # Trigger initial Fortuna seed in master process before preforking worker pool.
    _ = rng.read(16)

    out = sys.stdout.buffer
    remaining = nbytes
    while remaining > 0:
        # Spawn a prefork batch of workers concurrently (standard WSGI/daemon prefork pattern)
        batch = []
        temp_rem = remaining
        while temp_rem > 0 and len(batch) < pool_size:
            s_len = min(bytes_per_stream, temp_rem)
            batch.append(s_len)
            temp_rem -= s_len

        workers = []
        for stream_len in batch:
            r_fd, w_fd = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(r_fd)
                for prev_r, _ in workers:
                    os.close(prev_r)
                try:
                    Random.atfork()
                    left = stream_len
                    while left > 0:
                        block = rng.read(min(65536, left))
                        view = memoryview(block)
                        sent = 0
                        while sent < len(block):
                            sent += os.write(w_fd, view[sent:])
                        left -= len(block)
                finally:
                    os.close(w_fd)
                    os._exit(0)
            else:
                os.close(w_fd)
                workers.append((r_fd, (pid, stream_len)))

        for r_fd, (pid, stream_len) in workers:
            data = read_exact_fd(r_fd, stream_len)
            os.close(r_fd)
            _, status = os.waitpid(pid, 0)
            if status != 0:
                raise RuntimeError("PyCrypto forked worker exited with status %d" % status)
            out.write(data)
            remaining -= stream_len

    out.flush()


def main():
    nbytes = int(sys.argv[1])
    mode = sys.argv[2] if len(sys.argv) > 2 else "atfork"
    bytes_per_stream = int(sys.argv[3]) if len(sys.argv) > 3 else 125000

    if mode == "stream":
        collect_stream(nbytes)
    elif mode == "atfork":
        collect_atfork(nbytes, bytes_per_stream)
    else:
        raise ValueError("Unknown pycrypto mode: %s (expected atfork or stream)" % mode)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
