import secrets
import time

from rsa import is_probable_prime


def safe_prime(bits: int) -> int:
    """p = 2q + 1 with p and q both prime. Uses our own is_probable_prime."""
    while True:
        q = secrets.randbits(bits - 1) | (1 << (bits - 2)) | 1
        if is_probable_prime(q) and is_probable_prime(2 * q + 1):
            return 2 * q + 1


def dh_keypair(p: int, g: int, private: int | None = None) -> tuple[int, int]:
    """Returns (private, public). The private value is random in [2, p-2]
    unless one is given (only used to reproduce the handout check values)."""
    if private is None:
        private = secrets.randbelow(p - 3) + 2
    return private, pow(g, private, p)


def dh_shared(p: int, other_public: int, mine_private: int) -> int:
    """Shared secret. Rejects public values outside 2 .. p-2."""
    if not 2 <= other_public <= p - 2:
        raise ValueError("public value out of range")
    return pow(other_public, mine_private, p)


if __name__ == "__main__":
    print("B1 - check values (p = 23, g = 5)")
    a_priv, a_pub = dh_keypair(23, 5, private=6)
    b_priv, b_pub = dh_keypair(23, 5, private=15)
    print(f"  Alice publishes {a_pub}, Bob publishes {b_pub}")
    print(f"  Alice computes {dh_shared(23, b_pub, a_priv)}, Bob computes {dh_shared(23, a_pub, b_priv)}")

    print("\nB1 - 256-bit safe prime, g = 2")
    start = time.perf_counter()
    p = safe_prime(256)
    print(f"  p = {p}")
    print(f"  generated in {time.perf_counter() - start:.2f} s")
    a_priv, a_pub = dh_keypair(p, 2)
    b_priv, b_pub = dh_keypair(p, 2)
    print(f"  same secret on both sides: {dh_shared(p, b_pub, a_priv) == dh_shared(p, a_pub, b_priv)}")
