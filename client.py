import time

from cryptography.exceptions import InvalidTag

from p4_kdc import build_realm, dec, enc, pack, salt_for, string2key, unpack, SERVICE, SERVICE_PASSWORD


def as_exchange(kdc, principal: str, password: str) -> tuple[bytes, bytes]:
    """Pre-authenticate. Returns (tgt, session_key).
    The client proves it knows the password by encrypting the current time
    with the key derived from it. Raises PermissionError if the KDC rejects it."""
    client_key = string2key(password, salt_for(principal))
    preauth = enc(client_key, pack({"t": time.time()}))
    try:
        tgt, enc_part = kdc.as_req(principal, preauth)
    except InvalidTag:
        raise PermissionError("pre-authentication failed: wrong password")
    session_key = bytes.fromhex(unpack(dec(client_key, enc_part))["skey"])
    return tgt, session_key


def make_authenticator(key: bytes, cname: str, t: float | None = None) -> tuple[bytes, float]:
    """enc(key, pack({'cname': cname, 't': t})), and the t it used."""
    if t is None:
        t = time.time()
    return enc(key, pack({"cname": cname, "t": t})), t


def tgs_exchange(kdc, tgt, session_key, cname, service) -> tuple[bytes, bytes]:
    """Returns (service_ticket, service_session_key)."""
    authenticator, _ = make_authenticator(session_key, cname)
    ticket, enc_part = kdc.tgs_req(tgt, authenticator, service)
    service_session_key = bytes.fromhex(unpack(dec(session_key, enc_part))["skey"])
    return ticket, service_session_key


def verify_ap_rep(service_session_key: bytes, ap_rep: bytes, t_sent: float) -> bool:
    """Mutual authentication: True only if the service proved it holds the key,
    that is, it could decrypt the client's authenticator and echo back its timestamp."""
    try:
        reply = unpack(dec(service_session_key, ap_rep))
    except InvalidTag:
        return False
    return reply.get("t") == t_sent


if __name__ == "__main__":
    from service import Service

    kdc = build_realm()
    print("C1 - Alice logs in with the right password")
    tgt, session_key = as_exchange(kdc, "alice", "Primavera-2026!")
    ticket, svc_key = tgs_exchange(kdc, tgt, session_key, "alice", SERVICE)
    print("  TGT and service ticket obtained")

    service = Service(SERVICE, SERVICE_PASSWORD)
    authenticator, t = make_authenticator(svc_key, "alice")
    name, ap_rep = service.accept(ticket, authenticator)
    print(f"  service accepted '{name}', mutual authentication: {verify_ap_rep(svc_key, ap_rep, t)}")

    print("\nC1 - Alice logs in with a wrong password")
    try:
        as_exchange(kdc, "alice", "wrong-password")
    except PermissionError as error:
        print(f"  rejected: {error}")
