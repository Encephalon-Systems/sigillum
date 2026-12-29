#!/usr/bin/env python3
# Prints the SHA-2 constants as Ada, for src/sigillum-sha2.adb.
# The SHA-2 constants from their definition (FIPS 180-4, 4.2 and 5.3):
# fractional parts of cube and square roots of the first primes.
def primes(n):
    ps, k = [], 2
    while len(ps) < n:
        if all(k % p for p in ps): ps.append(k)
        k += 1
    return ps
def iroot(x, r):
    lo, hi = 0, 1 << (x.bit_length() // r + 2)
    while lo < hi:
        m = (lo + hi + 1) // 2
        if m ** r <= x: lo = m
        else: hi = m - 1
    return lo
def frac(p, r, bits): return iroot(p << (r * bits), r) & ((1 << bits) - 1)
P = primes(80)
def ada(name, vals, digits, per):
    out = [f"   {name} : constant array (0 .. {len(vals)-1}) of Unsigned_{digits*4} :=\n     ["]
    items = [f"16#{v:0{digits}X}#" for v in vals]
    lines = [", ".join(items[i:i+per]) for i in range(0, len(items), per)]
    out[0] += (",\n      ").join(lines) + "];"
    return out[0]
print(ada("K_256", [frac(p, 3, 32) for p in P[:64]], 8, 6))
print(ada("K_512", [frac(p, 3, 64) for p in P], 16, 4))
print(ada("Start_256", [frac(p, 2, 32) for p in P[:8]], 8, 4))
print(ada("Start_384", [frac(p, 2, 64) for p in P[8:16]], 16, 4))
print(ada("Start_512", [frac(p, 2, 64) for p in P[:8]], 16, 4))
