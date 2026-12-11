import secrets
import unittest

from basics import egcd, modinv
from rsa import (decrypt, encrypt, forge_product, generate_keypair, is_probable_prime,
                 keypair_from_primes, miller_rabin, random_prime, sign, verify)

TOY_PUB = (3233, 17)
TOY_PRIV = (3233, 2753)
CARMICHAEL = [561, 1105, 1729, 2465, 2821, 6601, 8911]


def primes_below(limit: int) -> set[int]:
    """Sieve of Eratosthenes, used as the reference list."""
    is_prime = [True] * limit
    is_prime[0] = is_prime[1] = False
    for i in range(2, int(limit ** 0.5) + 1):
        if is_prime[i]:
            for j in range(i * i, limit, i):
                is_prime[j] = False
    return {i for i in range(limit) if is_prime[i]}


class TestPrimality(unittest.TestCase):
    def test_handout_values(self):
        self.assertFalse(is_probable_prime(561))
        self.assertFalse(is_probable_prime(2**67 - 1))
        self.assertTrue(is_probable_prime(2**89 - 1))
        self.assertTrue(is_probable_prime(2**127 - 1))

    def test_all_numbers_below_10000(self):
        primes = primes_below(10000)
        for n in range(10000):
            self.assertEqual(is_probable_prime(n), n in primes, n)

    def test_carmichael_numbers(self):
        for n in CARMICHAEL:
            self.assertFalse(is_probable_prime(n), n)

    def test_carmichael_numbers_miller_rabin_alone(self):
        for n in CARMICHAEL:
            self.assertFalse(miller_rabin(n), n)

    def test_random_prime_has_exact_size(self):
        for bits in (16, 64, 256):
            p = random_prime(bits)
            self.assertEqual(p.bit_length(), bits)
            self.assertTrue(is_probable_prime(p))


class TestToyKey(unittest.TestCase):
    def test_n_and_phi(self):
        pub, priv, phi = keypair_from_primes(61, 53, 17)
        self.assertEqual(pub, TOY_PUB)
        self.assertEqual(priv, TOY_PRIV)
        self.assertEqual(phi, 3120)

    def test_modinv(self):
        self.assertEqual(modinv(17, 3120), 2753)

    def test_modinv_no_inverse(self):
        with self.assertRaises(ValueError):
            modinv(6, 3120)

    def test_egcd_large_numbers(self):
        """Two consecutive Fibonacci numbers are the worst case for Euclid:
        thousands of steps, which a recursive egcd could not handle."""
        a, b = 1, 1
        for _ in range(5000):
            a, b = b, a + b
        g, x, y = egcd(b, a)
        self.assertEqual(g, 1)
        self.assertEqual(b * x + a * y, 1)
        self.assertEqual(modinv(a, b) * a % b, 1)

    def test_encrypt_decrypt(self):
        self.assertEqual(encrypt(TOY_PUB, 65), 2790)
        self.assertEqual(decrypt(TOY_PRIV, 2790), 65)

    def test_encrypt_rejects_out_of_range(self):
        with self.assertRaises(ValueError):
            encrypt(TOY_PUB, 3233)
        with self.assertRaises(ValueError):
            encrypt(TOY_PUB, 5000)
        with self.assertRaises(ValueError):
            encrypt(TOY_PUB, -1)

    def test_sign_verify(self):
        self.assertEqual(sign(TOY_PRIV, 2), 1027)
        self.assertEqual(sign(TOY_PRIV, 3), 1857)
        self.assertTrue(verify(TOY_PUB, 2, 1027))
        self.assertFalse(verify(TOY_PUB, 2, 1028))


class TestForgery(unittest.TestCase):
    def test_forge_signature_on_6(self):
        m, s = forge_product(TOY_PUB, 2, 1027, 3, 1857)
        self.assertEqual(m, 6)
        self.assertEqual(s, 2902)
        self.assertEqual(s, sign(TOY_PRIV, 6))
        self.assertTrue(verify(TOY_PUB, m, s))


class TestKeyGeneration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pub, cls.priv = generate_keypair(2048)

    def test_key_size(self):
        self.assertEqual(self.pub[0].bit_length(), 2048)
        self.assertEqual(self.pub[1], 65537)

    def test_round_trip_50_messages(self):
        for _ in range(50):
            m = secrets.randbelow(self.pub[0])
            self.assertEqual(decrypt(self.priv, encrypt(self.pub, m)), m)

    def test_text_message(self):
        m = int.from_bytes(b"hello RSA", "big")
        self.assertEqual(decrypt(self.priv, encrypt(self.pub, m)), m)

    def test_sign_verify_2048(self):
        m = secrets.randbelow(self.pub[0])
        self.assertTrue(verify(self.pub, m, sign(self.priv, m)))


if __name__ == "__main__":
    unittest.main()
