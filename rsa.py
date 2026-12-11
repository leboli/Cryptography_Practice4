import secrets
import time

from basics import egcd, modinv

SMALL_PRIMES = [p for p in range(2, 1000) if all(p % q != 0 for q in range(2, int(p ** 0.5) + 1))]


def miller_rabin(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin test for an odd n > 3. False means n is surely composite."""
    r, d = 0, n - 1
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin, after trial division by small primes."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    return miller_rabin(n, rounds)


def random_prime(bits: int) -> int:
    """A random prime of exactly `bits` bits."""
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def keypair_from_primes(p: int, q: int, e: int = 65537) -> tuple[tuple, tuple, int]:
    """Builds the key from two given primes. Returns ((n, e), (n, d), phi).
    d comes from our own modinv. Raises ValueError if e is not invertible mod phi."""
    n = p * q
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)
    return (n, e), (n, d), phi


def generate_keypair(bits: int = 2048, e: int = 65537) -> tuple[tuple, tuple]:
    """Returns ((n, e), (n, d)). d comes from our own modinv.
    Retries until n has exactly `bits` bits and e is invertible mod phi(n)."""
    while True:
        p = random_prime(bits // 2)
        q = random_prime(bits - bits // 2)
        if p == q or (p * q).bit_length() != bits or egcd(e, (p - 1) * (q - 1))[0] != 1:
            continue
        pub, priv, _ = keypair_from_primes(p, q, e)
        return pub, priv


def encrypt(pub, m: int) -> int:
    n, e = pub
    if not 0 <= m < n:
        raise ValueError("message must satisfy 0 <= m < n")
    return pow(m, e, n)


def decrypt(priv, c: int) -> int:
    n, d = priv
    return pow(c, d, n)


def sign(priv, m: int) -> int:
    """Textbook signature: s = m^d mod n (no hashing, no padding)."""
    n, d = priv
    if not 0 <= m < n:
        raise ValueError("message must satisfy 0 <= m < n")
    return pow(m, d, n)


def verify(pub, m: int, s: int) -> bool:
    """A signature is valid when s^e mod n gives back m."""
    n, e = pub
    return 0 <= s < n and pow(s, e, n) == m


def forge_product(pub, m1, s1, m2, s2) -> tuple[int, int]:
    """Given valid signatures s1 on m1 and s2 on m2, return (m, s): a valid
    signature on a message that was never signed. No private key.
    Works because (m1*m2)^d = m1^d * m2^d (mod n)."""
    n, _ = pub
    return (m1 * m2) % n, (s1 * s2) % n


def time_keygen(bits: int, runs: int = 5) -> float:
    """Average time in seconds of generate_keypair over `runs` runs."""
    start = time.perf_counter()
    for _ in range(runs):
        generate_keypair(bits)
    return (time.perf_counter() - start) / runs


if __name__ == "__main__":
    print("A1 - primality checks")
    for n in [561, 2**67 - 1, 2**89 - 1, 2**127 - 1]:
        print(f"  is_probable_prime({n}) = {is_probable_prime(n)}")

    print("\nA1 - key generation times (average of 5 runs)")
    for bits in (1024, 2048):
        print(f"  {bits} bits: {time_keygen(bits):.3f} s")

    print("\nA2 - toy key p = 61, q = 53")
    pub, priv, phi = keypair_from_primes(61, 53, 17)
    print(f"  n = {pub[0]}, phi = {phi}, d = {priv[1]}")
    print(f"  encrypt(65) = {encrypt(pub, 65)}, decrypt(2790) = {decrypt(priv, 2790)}")

    pub2048, priv2048 = generate_keypair(2048)
    ok = 0
    for _ in range(50):
        m = secrets.randbelow(pub2048[0])
        ok += decrypt(priv2048, encrypt(pub2048, m)) == m
    print(f"  2048-bit round trips: {ok}/50 correct")

    print("\nA3 - forgery with the toy key")
    s2, s3 = sign(priv, 2), sign(priv, 3)
    m, s = forge_product(pub, 2, s2, 3, s3)
    print(f"  sign(2) = {s2}, sign(3) = {s3}")
    print(f"  forged signature on {m}: {s} (real one: {sign(priv, 6)}), verify = {verify(pub, m, s)}")
