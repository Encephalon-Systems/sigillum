#!/usr/bin/env python3
"""Writes a test root and three "localhost" certificates (P-256, RSA, P-384)
into the folder given, for tests/tls_lab.sh. Test keys, made fresh each time."""
import datetime, os, sys
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec

D = datetime.datetime
out = sys.argv[1]

def name(cn): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

def make(subject, key, issuer, issuer_key, ca, names=()):
    b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer)).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(D(2025, 1, 1)).not_valid_after(D(2035, 1, 1)))
    if ca:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    if names:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    return b.sign(issuer_key, hashes.SHA256())

def save(path, data): open(os.path.join(out, path), "wb").write(data)

root_k = rsa.generate_private_key(65537, 2048)
save("root.pem", make("Lab Root", root_k, "Lab Root", root_k, True).public_bytes(serialization.Encoding.PEM))
for kind, key in [("ec", ec.generate_private_key(ec.SECP256R1())), ("rsa", rsa.generate_private_key(65537, 2048)),
                  ("p384", ec.generate_private_key(ec.SECP384R1()))]:
    save(kind + ".pem", make("localhost", key, "Lab Root", root_k, False, ["localhost"])
         .public_bytes(serialization.Encoding.PEM))
    save(kind + ".key", key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
