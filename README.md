# Practice 4: RSA, Diffie–Hellman and Kerberos

20357 Cryptography · Universidad CEU San Pablo · 2026/27

**Author:** Lucía Eboli Courreges (individual submission)

**Repository:** https://github.com/leboli/Cryptography_Practice4

## 1. How to run

Python 3.11 or later. Parts A and B use only the standard library. Part C needs the
`cryptography` package and the lecturer's `p4_kdc.py`, which must be copied into this
folder (it is not part of the submission).

```
pip install cryptography
python rsa.py                              # A1, A2, A3
python dh.py                               # B1
python mitm.py                             # B2
python client.py                           # C1 (and C2 accepting Alice)
python service.py                          # C3
python -m unittest discover -s tests -v    # all tests
```

Files: `basics.py` (egcd, modinv, xor_bytes from Practice 1), `rsa.py`, `dh.py`,
`mitm.py`, `client.py`, `service.py`, `tests/`.

## 2. Part A: RSA

**A1.** `is_probable_prime` does trial division by the primes below 1000 and then
Miller–Rabin with 40 rounds (bases from `secrets`). All the check values match:
561 → False, 2^67−1 → False, 2^89−1 → True, 2^127−1 → True. The tests also compare it
with a sieve for every number below 10 000 and run it on seven Carmichael numbers.
`d` is computed with my own `modinv` (built on `egcd`), never with `pow(e, -1, m)`.

Key-generation time, average of 5 runs (Python 3.14, Windows 11 laptop):

| Size | Average time |
|---|---|
| 1024 bits | 0.22 s |
| 2048 bits | 3.02 s |

1024 bits is no longer enough because a 1024-bit modulus gives only about 80 bits of
security, which is within reach of a well-funded attacker with the number field sieve,
and NIST stopped allowing it in 2013.

**A2.** With the toy key p = 61, q = 53: n = 3233, φ(n) = 3120, d = 2753,
encrypt(65) = 2790 and decrypt(2790) = 65. 50 random messages round-trip correctly
under a fresh 2048-bit key.

Textbook RSA is deterministic: the same message always gives the same ciphertext.
If the message can only be "yes" or "no", an attacker just encrypts both words with
the public key and compares them with the captured ciphertext, and learns the
answer without breaking anything. Real RSA encryption (OAEP) adds random padding so
that the same message encrypts differently every time.

**A3.** From sign(2) = 1027 and sign(3) = 1857, `forge_product` returns
(6, 1027 · 1857 mod 3233) = (6, 2902), which is exactly sign(6) and `verify` accepts it.

Why it works: RSA is multiplicative. s1·s2 = m1^d · m2^d = (m1·m2)^d (mod n), so the
product of two valid signatures is a valid signature on the product of the messages.
No private key is needed.

Why PSS stops it: with PSS the value raised to d is not the message but an encoding
built from a hash of the message plus a random salt, with a fixed structure. The
product of two encodings is not the valid encoding of any message, and the attacker
cannot choose a message whose encoding equals that product because the hash is one-way.
So the multiplicative relation between signatures is useless.

## 3. Part B: Diffie–Hellman

**B1.** With p = 23, g = 5 and private values 6 and 15, Alice publishes 8, Bob publishes
19, and both get the shared secret 2. `dh_shared` raises `ValueError` for public values
outside 2 … p−2.

Why the range check: if the public value is 1, the shared secret is 1^x = 1; if it is
p−1, the secret is (−1)^x, so it is 1 or p−1. An attacker in the middle who replaces
the public values with 1 or p−1 knows the "shared" secret without knowing any private
value (at most two guesses), and can read and change all the traffic. The values 0 and
p give secret 0, which is even worse.

A 256-bit safe prime with g = 2 takes between 0.2 and 0.8 s to generate (it is random:
it needs q and 2q+1 to be prime at the same time). 256 bits is not enough because the
discrete logarithm modulo a 256-bit prime can be computed with the number field sieve
on ordinary hardware; current recommendations are at least 2048 bits (or elliptic curves).

**B2.** Transcript of `python mitm.py` (numbers shortened):

```
Alice -> Bob     : A = 429335258260...
Mallory -> Bob   : A replaced by M = 106761559622...
Bob -> Alice     : B = 762595365659...
Mallory -> Alice : B replaced by M = 106761559622...
Alice -> Bob     : ciphertext 0f8fe5319d5c59bc0dfe43518f9b1293d8450b0d4a2fa581a1086b5fd6
Mallory reads    : b'Meet me at 18:00 in room 2.04'
Mallory -> Bob   : ciphertext efec254257a8fde3bbe08518d8e96f2803a26e403f38ee53869f7f97d1
Bob reads        : b'Meet me at 18:00 in room 2.04'  (no error, nothing looks wrong)
```

Alice shares one key with Mallory, and Bob another one. Mallory decrypts with the first,
reads, and re-encrypts with the second. Neither Alice nor Bob can notice.

The fix: Bob has an RSA key pair from Part A and sends B together with
sign(priv_bob, H(B)), H = SHA-256 reduced mod n. Alice checks it with Bob's public key.
Without Mallory the signature is valid and the exchange is accepted. With Mallory, her
value M comes with a signature made with her own key (she does not have Bob's), so
verification with Bob's public key fails and Alice aborts. I also try the other thing
Mallory can do: forward Bob's genuine signature next to her own value M. It fails too,
because that signature is on H(B), not on H(M):

```
Mallory -> Alice : B replaced by M = 179380909126..., signed with Mallory's own key
Alice            : signature INVALID with Bob's public key, substitution detected, abort

Mallory -> Alice : B replaced by M = 348307795483..., Bob's genuine signature kept
Alice            : signature INVALID with Bob's public key, substitution detected, abort
```

This only authenticates Bob to Alice. Alice does not sign A, so Mallory can still
replace A and impersonate Alice to Bob. Full protection needs both sides to sign (as
in station-to-station or TLS with client certificates), or the other side to be
authenticated some other way (in TLS, usually with a password once the channel is up).

"Alice knows Bob's public key in advance" means she got it through a channel Mallory
does not control: in practice, a certificate signed by a certification authority that
Alice already trusts (it comes with her browser or operating system), or a key
fingerprint checked in person (as in SSH or Signal). Part C gets the same guarantee
without any public key: each party shares a long-term symmetric key with the KDC,
derived from its password. Only the real service can decrypt its ticket and get the
session key, and only the real Alice knows the session key from the KDC, so whoever
can use that key is authenticated by the KDC.

## 4. Part C: Kerberos

**C1.** Alice with `Primavera-2026!` gets a TGT and a service ticket; with a wrong
password `as_exchange` raises `PermissionError`.

Where the wrong password is detected: the client derives a wrong key and encrypts the
pre-authentication timestamp with it. The **KDC** detects it inside `as_req`, when it
tries to decrypt the timestamp with the key it has stored for Alice: AES-GCM fails
(`InvalidTag`) and no TGT is issued. Thanks to pre-authentication, someone who only
*asks* the KDC for Alice's TGT without knowing her password gets nothing encrypted under
her key to guess against. That does not make offline guessing impossible: an
eavesdropper who captures a real login has the pre-auth timestamp and the AS-REP
`enc_part`, both encrypted with a key derived from the password, and can try candidate
passwords against them offline (this is what AS-REP roasting exploits when
pre-authentication is turned off). A strong password is still needed.

**C2.** The service derives its key from its keytab password with `string2key` and
`salt_for`, and never calls the KDC. All rows of the table give the expected result:
fresh authenticator accepted as `alice` and `verify_ap_rep` returns True; authenticator
naming `bob` rejected; 301 s in the future rejected; 120 s in the future accepted;
authenticator made with a random key rejected.

Why the service never contacts the KDC: the ticket already contains everything it
needs (client name and session key), encrypted with a key only the KDC and the service
know. If it is decrypted correctly it was made by the KDC. Contacting the KDC on every
request would cost a network round trip per login, make the KDC a bottleneck and a
single point of failure for every service, and give more traffic to attack.

**C3.** Without the cache, sending the same ticket and authenticator twice is accepted
twice (shown by `python service.py`). With the cache, the repeat is rejected and a fresh
authenticator on the same ticket is accepted. As in real Kerberos, the cache stores the
authenticator's contents, (cname, t), and not its ciphertext: encrypting the same
contents again produces a different ciphertext (new nonce), and that must still count
as a replay. Each entry is removed once its timestamp is more than SKEW in the past,
because then the time check rejects it anyway.

Simulation, one authentication per second for 20 minutes (1200 authentications):
**301 entries** in the cache at the end (the last 300 seconds plus the current one).

Retention time: an entry must be kept until its timestamp t is more than SKEW in the
past, that is until t + SKEW. It is not SKEW seconds from when it arrives, because an
authenticator is valid while |t − now| ≤ SKEW: one dated SKEW seconds in the future is
still valid 2·SKEW seconds after it arrives. So, counted from arrival, the worst case
is **2·SKEW = 600 s**. That is why the cache stores and expires by the authenticator's
timestamp.

Load balancer: if two copies of the service each have their own cache, an attacker can
send the captured pair to one copy and replay it to the other. The second copy has
never seen it and accepts it. The cache must be shared by all copies (for example a
common database or Redis) or the balancer must always send the same client to the same
copy.

## 5. What each design trusts

Part B needed Alice to know Bob's public key in advance: what is trusted is that
binding between the name "Bob" and a public key, in practice a certification authority. An
attacker who compromises the CA (or Bob's private key) can sign keys for anyone and do
the man-in-the-middle attack again without being detected, but cannot read past
traffic nor get passwords. Part C trusts the KDC: it knows the long-term key of every
user and service. An attacker who compromises the KDC (its database or the krbtgt key)
can impersonate any user to any service and issue tickets at will (golden ticket), and so
takes over the whole realm. Public-key systems spread the trust and need no online server;
Kerberos is simpler and faster but puts all the trust in one machine.

## 6. Notes

- Everything works as described; all 45 tests pass (`python -m unittest discover -s tests -v`, about 3–5 s).
- `egcd` in `basics.py` was rewritten as an iterative function (the Practice 1 version
  was recursive and would hit Python's recursion limit on large inputs; a test checks
  it on two consecutive Fibonacci numbers of about 3500 bits). `rsa.keypair_from_primes`
  builds a key from given primes; it is used by `generate_keypair` and by the toy-key
  check values (n = 3233, φ = 3120, d = 2753).
- `dh_keypair` has an optional `private` argument only to reproduce the handout check
  values. `Service` has an optional `replay_cache` argument (default True) only to show
  the replay attack of C3 without the cache.
- Times depend on the machine and are random (prime search).

## 7. Use of AI

For this project I used Claude Code for the following:

- Review for each part against the hand out.
- Test generation.
- Fixing bugs and making the code more robust.
- Helping me write the answers to the report questions.
- Final review of the submission against the handout.


I reviewed and edited all the generated tests, code and text before including them, and I ran the tests and the measurement scripts myself to check that they work and that the numbers in this report are the ones they produce.