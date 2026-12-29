# Sigillum

Sigillum ("a seal") is TLS 1.3 in Ada, written in SPARK, with every piece
of its cryptography written here too: no OpenSSL, no C, nothing borrowed.
It is part of Encephalon Systems, beside Libellus, Pictura and Tabula, and
it is what Nuntius (the HTTPS client) is built on.

It works: it connects to real servers, checks their certificates
against the system's roots, and reads and writes through TLS 1.3. Its
proof comes next (see below).

`Sigillum.TLS` does no I/O of its own: the caller moves bytes between it
and the network, and gives it randomness and the time. It offers TLS 1.3
only, X25519 only, and the three TLS 1.3 ciphers (ChaCha20-Poly1305
first). No resumption, no early data, no client certificate (an empty
one is sent if asked).

- **No heap.** The caller gives every buffer.
- **Constant time where a secret is used.** No branch, and no table
  indexed, by a secret: AES computes its S-box, GHASH and Poly1305 multiply
  with masks, X25519 swaps by arithmetic. Tags are compared with `Same`,
  which looks at every byte whatever it finds.
- **Secrets are wiped** when no longer wanted, by calls the compiler keeps
  (`Sigillum.Wipe`).
- **Refused before read.** The authenticated ciphers check the tag first,
  and give no plain text for a forged message.

## What it has

| Package | What | Standard |
|---|---|---|
| `Sigillum.SHA2` | SHA-256, SHA-384, SHA-512 | FIPS 180-4 |
| `Sigillum.HMAC` | HMAC over them | RFC 2104 |
| `Sigillum.HKDF` | HKDF, from which TLS 1.3 draws its keys | RFC 5869 |
| `Sigillum.ChaCha20`, `Sigillum.Poly1305`, `Sigillum.ChaCha20_Poly1305` | the cipher of `TLS_CHACHA20_POLY1305_SHA256` | RFC 8439 |
| `Sigillum.AES`, `Sigillum.AES_GCM` | the ciphers of `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384` | FIPS 197, SP 800-38D |
| `Sigillum.X25519` | the key exchange | RFC 7748 |
| `Sigillum.RSA` | RSA signatures checked: PKCS #1 v1.5 and PSS; keys of 2048 to 4096 bits | RFC 8017 |
| `Sigillum.ECDSA` | ECDSA signatures checked on P-256 and P-384 | FIPS 186-5 |
| `Sigillum.Big` | numbers to 4096 bits, Montgomery arithmetic; for public values only | |
| `Sigillum.DER`, `Sigillum.PEM` | the encodings certificates come in, read strictly | X.690, RFC 7468 |
| `Sigillum.X509` | certificates read, and chains checked to trusted roots for a host and a time | RFC 5280, 6125 |
| `Sigillum.TLS` | the TLS 1.3 client: handshake, key schedule, records, key updates | RFC 8446 |

A chain is checked from the server's certificate to a trusted root:
every signature, every date, CA flags, key usages and path lengths, and
the host against the certificate's DNS names (a wildcard stands for one
whole leftmost label). Refused rather than guessed: SHA-1 signatures, RSA
keys under 2048 bits, unknown critical extensions, CAs constrained by name
(not checked yet, so not trusted), IP addresses as hosts (not yet).

Signatures are only checked, never made, so `Big` may branch on its
values: everything it sees is public. An RSA encoding is built whole and
compared, never parsed, so no lax parse can be forged against; an ECDSA
key is refused unless it is on its curve, a signature unless it is
strict DER.

Speed, on one core: ChaCha20-Poly1305 and SHA-256 about 200 MB/s. AES-GCM
about 1 MB/s, the price of an S-box computed rather than looked up; TLS
offers ChaCha20 first, which nearly every server takes. A bitsliced AES,
constant time and fast, is planned.

## Tests

```sh
gprbuild -P tests/sigillum_tests.gpr
./bin/tests-contracts-off/test_sigillum
SIGILLUM_CONTRACTS=on gprbuild -P tests/sigillum_tests.gpr   # contracts checked too
./bin/tests-contracts-on/test_sigillum
```

Every answer is checked against the published examples (FIPS 180-4 and
197, RFC 4231, 5869, 7748 and 8439) and against `tests/data`, written by
`tools/vectors.py` from Python's `hashlib`, `hmac` and the `cryptography`
package: every message length across the block sizes, keys on both sides
of the block size, X25519 inputs past the field and of small order, RSA
and ECDSA keys of every size and hash made fresh by `cryptography`. Every
signature is checked, then refused with one bit changed, another message,
another hash or scheme or curve, a key off its curve, a padded DER. Every
sealed message is opened, then refused with one bit changed in its tag,
its cipher text or its associated data. The references are used only to
check; none of their code is in Sigillum. Every root certificate the
system trusts is read, and those signed by themselves are checked.

The SHA-2 constants are computed from their definition by
`tools/constants.py`, not copied.

`tests/tls_lab.sh` runs the client (`examples/tls_get`) against OpenSSL's
`s_server` on this machine: each suite and key kind must connect, and a
TLS 1.2 server, one without X25519 and one whose root is not trusted must
each be refused. `bin/tls_get HOST` fetches a page from any server, as a
trial.

## Proof

Written in SPARK from the start; the proof (no run-time error for any
input the preconditions allow) is the next step, once all of it works.

## Licence

MIT.
