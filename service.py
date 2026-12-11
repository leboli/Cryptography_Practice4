import time

from cryptography.exceptions import InvalidTag

from p4_kdc import dec, enc, pack, salt_for, string2key, unpack, SKEW


class Service:
    """A Kerberized service. It only knows its own password (its keytab) and
    validates tickets offline: it never talks to the KDC."""

    def __init__(self, name: str, password: str, replay_cache: bool = True):
        self.name = name
        self.key = string2key(password, salt_for(name))
        self.replay_cache = replay_cache
        self.cache = {}

    def accept(self, ticket: bytes, authenticator: bytes, now: float | None = None) -> tuple[str, bytes]:
        """Returns (client name, ap_rep), or raises PermissionError."""
        if now is None:
            now = time.time()

        try:
            ticket_data = unpack(dec(self.key, ticket))
        except InvalidTag:
            raise PermissionError("ticket not encrypted with this service's key")
        session_key = bytes.fromhex(ticket_data["skey"])

        try:
            auth = unpack(dec(session_key, authenticator))
        except InvalidTag:
            raise PermissionError("authenticator not encrypted with the session key")

        if auth["cname"] != ticket_data["cname"]:
            raise PermissionError("name in authenticator does not match the ticket")
        if abs(auth["t"] - now) > SKEW:
            raise PermissionError("authenticator timestamp outside the allowed skew")

        if self.replay_cache:
            self.check_replay(auth["cname"], auth["t"], now)

        ap_rep = enc(session_key, pack({"t": auth["t"]}))
        return ticket_data["cname"], ap_rep

    def check_replay(self, cname: str, t: float, now: float):
        """Rejects an authenticator already seen. As in real Kerberos, an
        authenticator is identified by its contents (client name, timestamp),
        not by its ciphertext. Each entry is kept until its timestamp is more
        than SKEW in the past: after that the skew check rejects it anyway, so
        it can be forgotten."""
        self.cache = {entry: t_e for entry, t_e in self.cache.items() if t_e + SKEW >= now}
        if (cname, t) in self.cache:
            raise PermissionError("replayed authenticator")
        self.cache[(cname, t)] = t


if __name__ == "__main__":
    from client import as_exchange, make_authenticator, tgs_exchange
    from p4_kdc import build_realm, SERVICE, SERVICE_PASSWORD

    kdc = build_realm()
    tgt, session_key = as_exchange(kdc, "alice", "Primavera-2026!")
    ticket, svc_key = tgs_exchange(kdc, tgt, session_key, "alice", SERVICE)
    authenticator, t = make_authenticator(svc_key, "alice")

    print("C3 - replay against the service WITHOUT a replay cache")
    service = Service(SERVICE, SERVICE_PASSWORD, replay_cache=False)
    print(f"  first:  accepted as {service.accept(ticket, authenticator)[0]}")
    print(f"  replay: accepted as {service.accept(ticket, authenticator)[0]}  <- the attack works")

    print("\nC3 - same replay WITH the replay cache")
    service = Service(SERVICE, SERVICE_PASSWORD)
    print(f"  first:  accepted as {service.accept(ticket, authenticator)[0]}")
    try:
        service.accept(ticket, authenticator)
    except PermissionError as error:
        print(f"  replay: rejected ({error})")
    fresh, _ = make_authenticator(svc_key, "alice")
    print(f"  fresh authenticator, same ticket: accepted as {service.accept(ticket, fresh)[0]}")

    print("\nC3 - one authentication per second for 20 minutes")
    service = Service(SERVICE, SERVICE_PASSWORD)
    start = time.time()
    for second in range(20 * 60):
        now = start + second
        authenticator, _ = make_authenticator(svc_key, "alice", t=now)
        service.accept(ticket, authenticator, now=now)
    print(f"  entries in the cache at the end: {len(service.cache)}")
