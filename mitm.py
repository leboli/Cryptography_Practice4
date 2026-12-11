import hashlib

from basics import xor_bytes
from dh import dh_keypair, dh_shared, safe_prime
from rsa import generate_keypair, sign, verify


def to_bytes(x: int) -> bytes:
    return x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")


def derive_key(secret: int) -> bytes:
    """The symmetric key: sha256 of the shared secret."""
    return hashlib.sha256(to_bytes(secret)).digest()


def H(value: int, n: int) -> int:
    """SHA-256 of a public value, as an integer reduced mod n."""
    return int.from_bytes(hashlib.sha256(to_bytes(value)).digest(), "big") % n


class Party:
    """Alice or Bob: one DH key pair and the key agreed with whoever answered."""

    def __init__(self, name: str, p: int, g: int):
        self.name = name
        self.p = p
        self.private, self.public = dh_keypair(p, g)
        self.key = None

    def complete(self, other_public: int):
        self.key = derive_key(dh_shared(self.p, other_public, self.private))

    def encrypt(self, msg: bytes) -> bytes:
        return xor_bytes(msg, self.key)

    def decrypt(self, ciphertext: bytes) -> bytes:
        return xor_bytes(ciphertext, self.key)


class Mallory:
    """Sits between Alice and Bob. Uses her own key pair towards both of them,
    so she ends up with one key shared with Alice and another shared with Bob."""

    def __init__(self, p: int, g: int):
        self.p = p
        self.private, self.public = dh_keypair(p, g)
        self.key_alice = None
        self.key_bob = None

    def intercept_from_alice(self, alice_public: int) -> int:
        self.key_alice = derive_key(dh_shared(self.p, alice_public, self.private))
        return self.public

    def intercept_from_bob(self, bob_public: int) -> int:
        self.key_bob = derive_key(dh_shared(self.p, bob_public, self.private))
        return self.public

    def relay(self, ciphertext: bytes) -> tuple[bytes, bytes]:
        """Reads Alice's message and re-encrypts it for Bob. Returns (plaintext, new ciphertext)."""
        plaintext = xor_bytes(ciphertext, self.key_alice)
        return plaintext, xor_bytes(plaintext, self.key_bob)


def attack(p: int, g: int, message: bytes) -> tuple[list[str], bytes, bytes]:
    """Unauthenticated DH with Mallory in the middle.
    Returns (transcript, what Mallory read, what Bob read)."""
    if len(message) > 32:
        raise ValueError("message must be at most 32 bytes")
    alice, bob, mallory = Party("Alice", p, g), Party("Bob", p, g), Mallory(p, g)
    log = []

    log.append(f"Alice -> Bob     : A = {alice.public}")
    to_bob = mallory.intercept_from_alice(alice.public)
    log.append(f"Mallory -> Bob   : A replaced by M = {to_bob}")
    bob.complete(to_bob)

    log.append(f"Bob -> Alice     : B = {bob.public}")
    to_alice = mallory.intercept_from_bob(bob.public)
    log.append(f"Mallory -> Alice : B replaced by M = {to_alice}")
    alice.complete(to_alice)

    ciphertext = alice.encrypt(message)
    log.append(f"Alice -> Bob     : ciphertext {ciphertext.hex()}")
    mallory_read, new_ciphertext = mallory.relay(ciphertext)
    log.append(f"Mallory reads    : {mallory_read!r}")
    log.append(f"Mallory -> Bob   : ciphertext {new_ciphertext.hex()}")
    bob_read = bob.decrypt(new_ciphertext)
    log.append(f"Bob reads        : {bob_read!r}  (no error, nothing looks wrong)")
    return log, mallory_read, bob_read


MALLORY_STRATEGIES = ("own_key", "keep_bob_signature")


def signed_exchange(p: int, g: int, bob_pub, bob_priv, with_mallory: bool = True,
                    strategy: str = "own_key") -> tuple[list[str], bool]:
    """Bob signs his public value with RSA; Alice already knows bob_pub.
    Mallory replaces B with her own value M. Having no Bob private key, she can
    either sign M with her own RSA key ("own_key") or forward Bob's genuine
    signature next to M ("keep_bob_signature"). Both must be detected.
    Returns (transcript, True if Alice accepted the value she received)."""
    if strategy not in MALLORY_STRATEGIES:
        raise ValueError(f"unknown strategy {strategy!r}")
    alice, bob = Party("Alice", p, g), Party("Bob", p, g)
    n = bob_pub[0]
    log = []

    B = bob.public
    signature = sign(bob_priv, H(B, n))
    log.append(f"Bob -> Alice     : B = {B}, signature = {signature}")

    if with_mallory:
        mallory = Mallory(p, g)
        B = mallory.public
        if strategy == "own_key":
            mallory_pub, mallory_priv = generate_keypair(n.bit_length())
            signature = sign(mallory_priv, H(B, mallory_pub[0]))
            log.append(f"Mallory -> Alice : B replaced by M = {B}, signed with Mallory's own key")
        else:
            log.append(f"Mallory -> Alice : B replaced by M = {B}, Bob's genuine signature kept")

    accepted = verify(bob_pub, H(B, n), signature)
    if accepted:
        alice.complete(B)
        log.append("Alice            : signature valid with Bob's public key, exchange accepted")
    else:
        log.append("Alice            : signature INVALID with Bob's public key, substitution detected, abort")
    return log, accepted


if __name__ == "__main__":
    p, g = safe_prime(256), 2

    print("B2 - Mallory in the middle, no authentication\n")
    log, _, _ = attack(p, g, b"Meet me at 18:00 in room 2.04")
    print("\n".join(log))

    print("\nB2 - Bob signs his public value (RSA 2048)\n")
    bob_pub, bob_priv = generate_keypair(2048)
    log, _ = signed_exchange(p, g, bob_pub, bob_priv, with_mallory=False)
    print("\n".join(log))
    for strategy in MALLORY_STRATEGIES:
        print()
        log, _ = signed_exchange(p, g, bob_pub, bob_priv, with_mallory=True, strategy=strategy)
        print("\n".join(log))
