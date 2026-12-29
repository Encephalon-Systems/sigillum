# Sigillum

Sigillum ("a seal") is TLS 1.3 in Ada, written in SPARK, with every piece
of its cryptography written here too: no OpenSSL, no C, nothing borrowed.
It is part of Encephalon Systems, beside Libellus, Pictura and Tabula, and
it is what Nuntius (the HTTPS client) is built on.

> [!WARNING]
> **Sigillum has not been reviewed by anyone outside this project. Do not
> rely on it to protect anything that matters.** Its cryptography and its
> TLS are new, written by one project, and tested, but not yet examined by
> cryptographers. What its tests show is that it agrees with the standards'
> examples, with Python's `cryptography` and with OpenSSL, and that it
> refuses what it should. They cannot show that it has no subtle flaw.
>
> The SPARK proof shows that the proved packages cannot crash, overflow
> or read outside a buffer; `Sigillum.TLS` itself is not proved (see
> Proof). The proof does **not** show that the cryptography is
> right, nor that secrets cannot leak through timing: Sigillum is written
> to run in constant time, but that has not been measured or proved.
> Where security matters, use a TLS library with years of review behind it
> (OpenSSL, BoringSSL, rustls) until Sigillum has had one.

It works: it connects to real servers, checks their certificates
against the system's roots, and reads and writes through TLS 1.3. All of
it but the TLS state machine is proved free of run-time errors (see
Proof).

`Sigillum.TLS` does no I/O of its own: the caller moves bytes between it
and the network, and gives it randomness and the time. It offers TLS 1.3
only, X25519 only, and the three TLS 1.3 ciphers (ChaCha20-Poly1305
first). No resumption, no early data, no client certificate (an empty
one is sent if asked).

- **No heap.** The caller gives every buffer.
- **Written for constant time where a secret is used** (not yet measured
  or proved; see the warning above). No branch, and no table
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

All of Sigillum is SPARK, and all of it passes SPARK's legality and flow
analysis. Every package but `Sigillum.TLS` and `Sigillum.X25519` is also **proved**: for every
input its preconditions allow, no run-time error (no overflow, no index
or range out of bounds, no division by zero), every contract holds, and
every loop ends.

| Package | Proved |
|---|---|
| SHA-2, HMAC, HKDF | yes |
| ChaCha20, Poly1305, ChaCha20-Poly1305 | yes |
| AES, AES-GCM | yes, except `AES.Encrypt` (see below) |
| X25519 | **partly**: 11 overflow checks open in the field arithmetic, and `Multiply` not analysed (see below) |
| Big (the numbers under RSA and ECDSA), ECDSA, RSA | yes |
| DER, PEM, X.509 | yes |
| TLS (the handshake and record layer) | **no**: flow analysis only |

`Sigillum.TLS` is the largest package and the one most in need of an
outside audit; its proof is left until then.

Two routines are not proved yet. The prover stalls preparing
`AES.Encrypt` and `X25519.Multiply`, before it has tried a single check:
both call the field multiplication at every round, and it inlines that
call each time. In X25519, the addition, subtraction and packing of
field elements leave 11 overflow checks open, because the bounds on
each 16-bit limb are not yet written as contracts. Both are covered by
the RFC test vectors, but neither is proved. What is proved is the
property, not the cryptography: a proved package can still compute the
wrong answer, which is what the tests are for.

To prove a package (gnatprove from Alire; a large unit may need
`ulimit -s unlimited`):

    gnatprove -P sigillum.gpr --level=2 --timeout=40 -u sigillum-x509.adb

## Licence

MIT.
