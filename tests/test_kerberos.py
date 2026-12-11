import secrets
import time
import unittest

from client import as_exchange, make_authenticator, tgs_exchange, verify_ap_rep
from p4_kdc import build_realm, SERVICE, SERVICE_PASSWORD, SKEW
from service import Service


class TestClient(unittest.TestCase):
    def setUp(self):
        self.kdc = build_realm()

    def test_login_ok(self):
        tgt, session_key = as_exchange(self.kdc, "alice", "Primavera-2026!")
        self.assertEqual(len(session_key), 16)
        ticket, svc_key = tgs_exchange(self.kdc, tgt, session_key, "alice", SERVICE)
        self.assertEqual(len(svc_key), 16)

    def test_wrong_password(self):
        with self.assertRaises(PermissionError):
            as_exchange(self.kdc, "alice", "Verano-2026!")


class ServiceTestCase(unittest.TestCase):
    """Gets one service ticket for Alice, shared by all the tests of the class."""

    @classmethod
    def setUpClass(cls):
        kdc = build_realm()
        tgt, session_key = as_exchange(kdc, "alice", "Primavera-2026!")
        cls.ticket, cls.svc_key = tgs_exchange(kdc, tgt, session_key, "alice", SERVICE)

    def setUp(self):
        self.service = Service(SERVICE, SERVICE_PASSWORD)
        self.now = time.time()


class TestService(ServiceTestCase):
    def test_fresh_authenticator_accepted(self):
        authenticator, t = make_authenticator(self.svc_key, "alice")
        name, ap_rep = self.service.accept(self.ticket, authenticator)
        self.assertEqual(name, "alice")
        self.assertTrue(verify_ap_rep(self.svc_key, ap_rep, t))

    def test_ap_rep_wrong_time_fails(self):
        authenticator, t = make_authenticator(self.svc_key, "alice")
        _, ap_rep = self.service.accept(self.ticket, authenticator)
        self.assertFalse(verify_ap_rep(self.svc_key, ap_rep, t + 1))

    def test_ap_rep_wrong_key_fails(self):
        authenticator, t = make_authenticator(self.svc_key, "alice")
        _, ap_rep = self.service.accept(self.ticket, authenticator)
        self.assertFalse(verify_ap_rep(secrets.token_bytes(16), ap_rep, t))

    def test_name_bob_rejected(self):
        authenticator, _ = make_authenticator(self.svc_key, "bob")
        with self.assertRaises(PermissionError):
            self.service.accept(self.ticket, authenticator)

    def test_301_seconds_future_rejected(self):
        authenticator, _ = make_authenticator(self.svc_key, "alice", t=self.now + 301)
        with self.assertRaises(PermissionError):
            self.service.accept(self.ticket, authenticator, now=self.now)

    def test_301_seconds_past_rejected(self):
        authenticator, _ = make_authenticator(self.svc_key, "alice", t=self.now - 301)
        with self.assertRaises(PermissionError):
            self.service.accept(self.ticket, authenticator, now=self.now)

    def test_120_seconds_future_accepted(self):
        authenticator, _ = make_authenticator(self.svc_key, "alice", t=self.now + 120)
        name, _ = self.service.accept(self.ticket, authenticator, now=self.now)
        self.assertEqual(name, "alice")

    def test_random_key_rejected(self):
        authenticator, _ = make_authenticator(secrets.token_bytes(16), "alice")
        with self.assertRaises(PermissionError):
            self.service.accept(self.ticket, authenticator)

    def test_ticket_for_other_service_rejected(self):
        other = Service(SERVICE, "another-password")
        authenticator, _ = make_authenticator(self.svc_key, "alice")
        with self.assertRaises(PermissionError):
            other.accept(self.ticket, authenticator)


class TestReplayCache(ServiceTestCase):
    def test_replay_accepted_without_cache(self):
        service = Service(SERVICE, SERVICE_PASSWORD, replay_cache=False)
        authenticator, _ = make_authenticator(self.svc_key, "alice")
        service.accept(self.ticket, authenticator)
        name, _ = service.accept(self.ticket, authenticator)
        self.assertEqual(name, "alice")

    def test_replay_rejected(self):
        authenticator, _ = make_authenticator(self.svc_key, "alice")
        self.service.accept(self.ticket, authenticator)
        with self.assertRaises(PermissionError):
            self.service.accept(self.ticket, authenticator)

    def test_fresh_authenticator_same_ticket_accepted(self):
        first, _ = make_authenticator(self.svc_key, "alice", t=self.now)
        second, _ = make_authenticator(self.svc_key, "alice", t=self.now + 1)
        self.service.accept(self.ticket, first, now=self.now)
        name, _ = self.service.accept(self.ticket, second, now=self.now + 1)
        self.assertEqual(name, "alice")

    def test_old_entries_removed(self):
        old, _ = make_authenticator(self.svc_key, "alice", t=self.now)
        self.service.accept(self.ticket, old, now=self.now)
        self.assertEqual(len(self.service.cache), 1)
        later = self.now + SKEW + 1
        new, _ = make_authenticator(self.svc_key, "alice", t=later)
        self.service.accept(self.ticket, new, now=later)
        self.assertEqual(len(self.service.cache), 1)
        self.assertNotIn(("alice", self.now), self.service.cache)
        self.assertIn(("alice", later), self.service.cache)

    def test_same_contents_reencrypted_rejected(self):
        """The cache works on the contents: the same (cname, t) encrypted again
        (new nonce, different ciphertext) is still a replay."""
        first, t = make_authenticator(self.svc_key, "alice", t=self.now)
        again, _ = make_authenticator(self.svc_key, "alice", t=t)
        self.assertNotEqual(first, again)
        self.service.accept(self.ticket, first, now=self.now)
        with self.assertRaises(PermissionError):
            self.service.accept(self.ticket, again, now=self.now)

    def test_twenty_minutes_simulation(self):
        for second in range(20 * 60):
            now = self.now + second
            authenticator, _ = make_authenticator(self.svc_key, "alice", t=now)
            self.service.accept(self.ticket, authenticator, now=now)
        self.assertEqual(len(self.service.cache), SKEW + 1)


if __name__ == "__main__":
    unittest.main()
