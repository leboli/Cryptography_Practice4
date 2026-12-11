import unittest

from dh import dh_keypair, dh_shared, safe_prime
from mitm import attack, signed_exchange
from rsa import generate_keypair, is_probable_prime


class TestExchange(unittest.TestCase):
    def test_handout_values(self):
        a_priv, a_pub = dh_keypair(23, 5, private=6)
        b_priv, b_pub = dh_keypair(23, 5, private=15)
        self.assertEqual(a_pub, 8)
        self.assertEqual(b_pub, 19)
        self.assertEqual(dh_shared(23, b_pub, a_priv), 2)
        self.assertEqual(dh_shared(23, a_pub, b_priv), 2)

    def test_rejects_out_of_range(self):
        for bad in (0, 1, 22, 23, 100, -5):
            with self.assertRaises(ValueError):
                dh_shared(23, bad, 6)

    def test_accepts_range_limits(self):
        dh_shared(23, 2, 6)
        dh_shared(23, 21, 6)

    def test_safe_prime(self):
        p = safe_prime(128)
        self.assertEqual(p.bit_length(), 128)
        self.assertTrue(is_probable_prime(p))
        self.assertTrue(is_probable_prime((p - 1) // 2))

    def test_both_parties_same_secret(self):
        p = safe_prime(256)
        a_priv, a_pub = dh_keypair(p, 2)
        b_priv, b_pub = dh_keypair(p, 2)
        self.assertEqual(dh_shared(p, b_pub, a_priv), dh_shared(p, a_pub, b_priv))


class TestMitm(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = safe_prime(128)
        cls.bob_pub, cls.bob_priv = generate_keypair(1024)

    def test_mallory_reads_and_bob_does_not_notice(self):
        message = b"transfer 100 EUR to Bob"
        _, mallory_read, bob_read = attack(self.p, 2, message)
        self.assertEqual(mallory_read, message)
        self.assertEqual(bob_read, message)

    def test_message_too_long(self):
        with self.assertRaises(ValueError):
            attack(self.p, 2, b"x" * 33)

    def test_signed_exchange_without_mallory_accepted(self):
        _, accepted = signed_exchange(self.p, 2, self.bob_pub, self.bob_priv, with_mallory=False)
        self.assertTrue(accepted)

    def test_signed_exchange_detects_substitution(self):
        _, accepted = signed_exchange(self.p, 2, self.bob_pub, self.bob_priv, with_mallory=True)
        self.assertFalse(accepted)

    def test_signed_exchange_detects_reused_bob_signature(self):
        _, accepted = signed_exchange(self.p, 2, self.bob_pub, self.bob_priv, with_mallory=True,
                                      strategy="keep_bob_signature")
        self.assertFalse(accepted)

    def test_unknown_strategy(self):
        with self.assertRaises(ValueError):
            signed_exchange(self.p, 2, self.bob_pub, self.bob_priv, strategy="nope")


if __name__ == "__main__":
    unittest.main()
