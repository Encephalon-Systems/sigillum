#!/usr/bin/env python3
"""Writes reference answers for Sigillum's tests, from Python's hashlib
and hmac and the cryptography package. Sigillum is checked against them;
none of their code is in Sigillum.

    python3 tools/vectors.py hashes > tests/data/hashes.txt
    python3 tools/vectors.py ciphers > tests/data/ciphers.txt
    python3 tools/vectors.py keys > tests/data/keys.txt
    python3 tools/vectors.py signatures > tests/data/signatures.txt
    python3 tools/vectors.py chains > tests/data/chains.txt

A line is a kind and its fields, in hex; "-" is empty:
    hash   ALG MESSAGE DIGEST
    hmac   ALG KEY MESSAGE TAG
    hkdf   ALG SALT SECRET INFO LENGTH OUTPUT
    chacha KEY NONCE COUNTER INPUT OUTPUT
    poly   KEY MESSAGE TAG
    aead   KEY NONCE ASSOCIATED PLAIN CIPHER TAG
    x25519 SCALAR U RESULT
    aes    KEY BLOCK ENCRYPTED
    gcm    KEY NONCE ASSOCIATED PLAIN CIPHER TAG
    rsa    MODULUS EXPONENT SCHEME ALG MESSAGE SIGNATURE   (SCHEME pkcs1 or pss)
    ecdsa  CURVE KEY ALG MESSAGE SIGNATURE                 (CURVE p256 or p384)
    chain  EXPECTED HOST NOW COUNT CERT... COUNT ROOT...   (certificates in DER, the server's first)
"""
import hashlib, hmac, random, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.poly1305 import Poly1305
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

rng = random.Random(8446)          # fixed: the file is the same each time
def blob(n): return bytes(rng.randrange(256) for _ in range(n))
def h(b): return b.hex() if b else "-"
ALGS = {"sha256": (hashlib.sha256, hashes.SHA256, 32),
        "sha384": (hashlib.sha384, hashes.SHA384, 48),
        "sha512": (hashlib.sha512, hashes.SHA512, 64)}

def hashes_file():
    for name, (f, _, _) in ALGS.items():
        for n in list(range(0, 301)) + [1000, 4096, 10007]:
            m = blob(n)
            print("hash", name, h(m), f(m).hexdigest())
    for name, (f, _, _) in ALGS.items():
        for k in [0, 1, 20, 31, 32, 48, 63, 64, 65, 111, 127, 128, 129, 200, 1000]:
            for n in [0, 1, 55, 56, 64, 111, 112, 128, 500]:
                key, m = blob(k), blob(n)
                print("hmac", name, h(key), h(m), hmac.new(key, m, f).hexdigest())
    for name, (_, alg, size) in ALGS.items():
        for salt_n, ikm_n, info_n, length in [(0, 22, 0, 42), (13, 22, 10, 42), (32, 32, 20, 1),
                                              (80, 80, 80, 82), (0, 1, 0, size), (16, 48, 30, size + 1),
                                              (5, 64, 200, 3 * size - 1), (0, 32, 13, 255 * size)]:
            salt, ikm, info = blob(salt_n), blob(ikm_n), blob(info_n)
            okm = HKDF(algorithm=alg(), length=length, salt=salt or None, info=info).derive(ikm)
            print("hkdf", name, h(salt), h(ikm), h(info), length, okm.hex())


def ciphers_file():
    for n in list(range(0, 130)) + [255, 256, 1000]:
        key, nonce, counter = blob(32), blob(12), rng.choice([0, 1, 7, 2**31])
        m = blob(n)
        enc = Cipher(algorithms.ChaCha20(key, counter.to_bytes(4, "little") + nonce), None).encryptor()
        print("chacha", h(key), h(nonce), counter, h(m), h(enc.update(m)))
    for n in list(range(0, 70)) + [127, 128, 129, 1000]:
        key, m = blob(32), blob(n)
        print("poly", h(key), h(m), Poly1305.generate_tag(key, m).hex())
    # keys that push the final reduction: s and r at their extremes
    for key in [bytes(32), b"\xff" * 32, b"\xff" * 16 + bytes(16), bytes(16) + b"\xff" * 16]:
        for m in [b"", b"\xff" * 16, b"\xff" * 47, bytes(64)]:
            print("poly", h(key), h(m), Poly1305.generate_tag(key, m).hex())
    for a_n, p_n in [(0, 0), (0, 1), (12, 0), (12, 114), (13, 15), (16, 16), (17, 17), (5, 300), (0, 1000), (100, 64)]:
        key, nonce, aad, plain = blob(32), blob(12), blob(a_n), blob(p_n)
        out = ChaCha20Poly1305(key).encrypt(nonce, plain, aad)
        print("aead", h(key), h(nonce), h(aad), h(plain), h(out[:-16]), out[-16:].hex())
    for size in [16, 32]:
        for key in [bytes(size), b"\xff" * size] + [blob(size) for _ in range(30)]:
            block = blob(16)
            enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
            print("aes", h(key), h(block), h(enc.update(block)))
        for a_n, p_n in [(0, 0), (0, 1), (13, 0), (13, 15), (16, 16), (17, 17), (20, 60), (5, 300), (0, 1000), (100, 64)]:
            key, nonce, aad, plain = blob(size), blob(12), blob(a_n), blob(p_n)
            out = AESGCM(key).encrypt(nonce, plain, aad)
            print("gcm", h(key), h(nonce), h(aad), h(plain), h(out[:-16]), out[-16:].hex())



def x25519(scalar, u):
    return X25519PrivateKey.from_private_bytes(scalar).exchange(X25519PublicKey.from_public_bytes(u))


def x25519_rfc(scalar, u):
    """RFC 7748, section 5, as its pseudocode says: for inputs the library
    refuses (those whose answer is zero)."""
    p = 2**255 - 19
    k = int.from_bytes(scalar, "little") & ~7 & ~(1 << 255) | (1 << 254)
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap: x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A, B = (x2 + z2) % p, (x2 - z2) % p
        AA, BB = A * A % p, B * B % p
        E = (AA - BB) % p
        C, D = (x3 + z3) % p, (x3 - z3) % p
        DA, CB = D * A % p, C * B % p
        x3, z3 = (DA + CB) ** 2 % p, x1 * (DA - CB) ** 2 % p
        x2, z2 = AA * BB % p, E * (AA + 121665 * E) % p
    if swap: x2, z2 = x3, z3
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def keys_file():
    p = 2**255 - 19
    for _ in range(200):
        scalar, u = blob(32), blob(32)
        assert x25519(scalar, u) == x25519_rfc(scalar, u)   # the two references agree
        print("x25519", h(scalar), h(u), x25519(scalar, u).hex())
    for _ in range(40):          # public keys made from the base point
        scalar = blob(32)
        print("x25519", h(scalar), h(bytes([9]) + bytes(31)), x25519(scalar, bytes([9]) + bytes(31)).hex())
    # u at and past p, and with the top bit set: read modulo p, top bit ignored
    for u in [0, p, p + 1, p + 5, 2**255 - 1, 2**256 - 1, 2**255 + 9, p - 1, 1, 2]:
        scalar = blob(32)
        print("x25519", h(scalar), h(u.to_bytes(32, "little")), x25519_rfc(scalar, u.to_bytes(32, "little")).hex())


def signatures_file():
    # Keys are made with a fixed seed's help only for the messages; RSA keys
    # come from the library and differ each run, so the file is written once.
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    pads = {"pkcs1": lambda a: padding.PKCS1v15(),
            "pss": lambda a: padding.PSS(mgf=padding.MGF1(a()), salt_length=a().digest_size)}
    for bits, e in [(2048, 65537), (2049, 65537), (2056, 65537), (3072, 65537), (4096, 65537), (2048, 3)]:
        key = rsa.generate_private_key(public_exponent=e, key_size=bits)
        n = key.public_key().public_numbers().n
        n_bytes = n.to_bytes((n.bit_length() + 7) // 8, "big")
        for scheme in ["pkcs1", "pss"]:
            for name, (_, alg, _) in ALGS.items():
                for m_n in [0, 50]:
                    m = blob(m_n)
                    sig = key.sign(m, pads[scheme](alg), alg())
                    print("rsa", h(n_bytes), h(e.to_bytes(3 if e > 255 else 1, "big")), scheme, name, h(m), h(sig))
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    for curve_name, curve in [("p256", ec.SECP256R1), ("p384", ec.SECP384R1)]:
        for _ in range(6):
            key = ec.generate_private_key(curve())
            point = key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            for name, (_, alg, _) in ALGS.items():
                for m_n in [0, 33]:
                    m = blob(m_n)
                    print("ecdsa", curve_name, h(point), name, h(m), h(key.sign(m, ec.ECDSA(alg()))))


def chains_file():
    """Certificate chains made with cryptography's builder, each with the
    verdict RFC 5280 and RFC 6125 give it."""
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from cryptography.hazmat.primitives.asymmetric import rsa, ec
    from cryptography.hazmat.primitives.serialization import Encoding
    D = datetime.datetime
    NOW = "20261228120000"
    START, END = D(2025, 1, 1), D(2030, 1, 1)

    def name(cn): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    def key(kind):
        return {"rsa2048": lambda: rsa.generate_private_key(65537, 2048),
                "rsa4096": lambda: rsa.generate_private_key(65537, 4096),
                "p256": lambda: ec.generate_private_key(ec.SECP256R1()),
                "p384": lambda: ec.generate_private_key(ec.SECP384R1())}[kind]()

    def cert(subject, subject_key, issuer, issuer_key, ca=False, path=None, names=(), start=START, end=END,
             usage=None, eku=None, extra=(), hash_alg=hashes.SHA256, key_usage=True):
        b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
             .public_key(subject_key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(start).not_valid_after(end))
        if ca or path is not None:
            b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=path), critical=True)
        if key_usage:
            b = b.add_extension(x509.KeyUsage(digital_signature=not ca, content_commitment=False,
                                              key_encipherment=False, data_encipherment=False, key_agreement=False,
                                              key_cert_sign=ca, crl_sign=ca, encipher_only=False,
                                              decipher_only=False), critical=True)
        if names:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
        if eku is not None:
            b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
        for ext, critical in extra:
            b = b.add_extension(ext, critical=critical)
        return b.sign(issuer_key, hash_alg())

    def der(c): return c.public_bytes(Encoding.DER).hex()
    def line(expected, host, chain, roots, now=NOW):
        print("chain", expected, host, now, len(chain), *map(der, chain), len(roots), *map(der, roots))

    root_k, inter_k, leaf_k = key("rsa2048"), key("p256"), key("p256")
    root = cert("Test Root", root_k, "Test Root", root_k, ca=True)
    inter = cert("Test Intermediate", inter_k, "Test Root", root_k, ca=True, path=0)
    server = [ExtendedKeyUsageOID.SERVER_AUTH]
    leaf = cert("www.example.org", leaf_k, "Test Intermediate", inter_k,
                names=["www.example.org", "Example.ORG"], eku=server)
    line("trusted", "www.example.org", [leaf, inter], [root])
    line("trusted", "example.org", [leaf, inter], [root])          # names compared without case
    line("wrong_host", "other.org", [leaf, inter], [root])
    line("wrong_host", "a.www.example.org", [leaf, inter], [root])
    line("no_path", "www.example.org", [leaf], [root])              # the intermediate is missing
    line("no_path", "www.example.org", [leaf, inter], [])           # nothing trusted
    line("trusted", "www.example.org", [leaf, inter], [inter])      # an intermediate may be trusted itself
    line("expired", "www.example.org", [leaf, inter], [root], now="20300101000001")
    line("not_yet_valid", "www.example.org", [leaf, inter], [root], now="20241231235959")

    # helpers sent in any order, some unrelated
    other_k = key("p256")
    other = cert("Other Intermediate", other_k, "Test Root", root_k, ca=True)
    line("trusted", "www.example.org", [leaf, other, inter], [root])

    wild = cert("*.example.net", leaf_k, "Test Intermediate", inter_k, names=["*.example.net"], eku=server)
    line("trusted", "a.example.net", [wild, inter], [root])
    line("wrong_host", "example.net", [wild, inter], [root])
    line("wrong_host", "a.b.example.net", [wild, inter], [root])
    too_wild = cert("*.net", leaf_k, "Test Intermediate", inter_k, names=["*.net"], eku=server)
    line("wrong_host", "example.net", [too_wild, inter], [root])

    client_only = cert("www.example.org", leaf_k, "Test Intermediate", inter_k, names=["www.example.org"],
                       eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
    line("not_for_servers", "www.example.org", [client_only, inter], [root])
    no_eku = cert("www.example.org", leaf_k, "Test Intermediate", inter_k, names=["www.example.org"])
    line("trusted", "www.example.org", [no_eku, inter], [root])

    # an intermediate that is no CA, one past its path length, one expired
    not_ca_k = key("p256")
    not_ca = cert("Test Intermediate", not_ca_k, "Test Root", root_k, ca=False, key_usage=False)
    leaf_under_not_ca = cert("www.example.org", leaf_k, "Test Intermediate", not_ca_k,
                             names=["www.example.org"], eku=server)
    line("no_path", "www.example.org", [leaf_under_not_ca, not_ca], [root])
    second_k = key("p256")
    second = cert("Second Intermediate", second_k, "Test Intermediate", inter_k, ca=True)
    deep_leaf = cert("www.example.org", leaf_k, "Second Intermediate", second_k, names=["www.example.org"])
    line("no_path", "www.example.org", [deep_leaf, second, inter], [root])     # inter allows none below it
    open_inter = cert("Test Intermediate", inter_k, "Test Root", root_k, ca=True)
    line("trusted", "www.example.org", [deep_leaf, second, open_inter], [root])
    old_inter = cert("Test Intermediate", inter_k, "Test Root", root_k, ca=True, end=D(2026, 1, 1))
    line("no_path", "www.example.org", [leaf, old_inter], [root])
    line("trusted", "www.example.org", [leaf, old_inter, inter], [root])      # the good one is found

    # a forged signature: the right names, another key
    forger_k = key("p256")
    forged = cert("www.example.org", leaf_k, "Test Intermediate", forger_k, names=["www.example.org"], eku=server)
    line("no_path", "www.example.org", [forged, inter], [root])

    # an unknown critical extension, and one that is not critical
    odd = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.1"), b"\x05\x00")
    line("unreadable", "www.example.org",
         [cert("www.example.org", leaf_k, "Test Intermediate", inter_k, names=["www.example.org"], extra=[(odd, True)]),
          inter], [root])
    line("trusted", "www.example.org",
         [cert("www.example.org", leaf_k, "Test Intermediate", inter_k, names=["www.example.org"], extra=[(odd, False)]),
          inter], [root])

    # a name-constrained intermediate is not trusted (not checked yet)
    constrained = cert("Test Intermediate", inter_k, "Test Root", root_k, ca=True,
                       extra=[(x509.NameConstraints([x509.DNSName("example.org")], None), True)])
    line("no_path", "www.example.org", [leaf, constrained], [root])

    # other keys and hashes: an RSA 4096 root signing with SHA-384, a P-384 root
    big_k = key("rsa4096")
    big_root = cert("Big Root", big_k, "Big Root", big_k, ca=True, hash_alg=hashes.SHA384)
    rsa_leaf_k = key("rsa2048")
    rsa_leaf = cert("rsa.example.org", rsa_leaf_k, "Big Root", big_k, names=["rsa.example.org"], hash_alg=hashes.SHA512)
    line("trusted", "rsa.example.org", [rsa_leaf], [big_root])
    p384_k = key("p384")
    p384_root = cert("P384 Root", p384_k, "P384 Root", p384_k, ca=True, hash_alg=hashes.SHA384)
    ec_leaf = cert("ec.example.org", leaf_k, "P384 Root", p384_k, names=["ec.example.org"], hash_alg=hashes.SHA384)
    line("trusted", "ec.example.org", [ec_leaf], [p384_root])
    line("no_path", "ec.example.org", [ec_leaf], [big_root, root])


{"chains": chains_file, "signatures": signatures_file, "hashes": hashes_file, "ciphers": ciphers_file, "keys": keys_file}[sys.argv[1]]()
