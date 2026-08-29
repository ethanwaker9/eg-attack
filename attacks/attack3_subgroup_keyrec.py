import time
import secrets
from gmpy2 import mpz, powmod, invert, isqrt, gcd
from eg.groups import _factorize
from eg.proofs import VulnChallenge, forge_range_I1

def element_of_order(group, prime_power):
    p = group.p
    exp = (p - 1) // prime_power
    ell = _prime_of(prime_power)
    while True:
        w = mpz(secrets.randbelow(int(p - 3))) + 2
        h = powmod(w, exp, p)
        if h != 1 and powmod(h, prime_power // ell, p) != 1:
            return h

def _prime_of(prime_power):
    f = _factorize(prime_power)
    return list(f.keys())[0]

def bsgs_order(group, base, target, order):
    p = group.p
    m = int(isqrt(mpz(order))) + 1
    table = {}
    e = mpz(1)
    for j in range(m):
        table.setdefault(e, j)
        e = e * base % p
    factor = invert(powmod(base, mpz(m), p), p)
    gamma = target % p
    for i in range(m + 1):
        if gamma in table:
            return (i * m + table[gamma]) % order
        gamma = gamma * factor % p
    raise ValueError('dlog not found')

def pohlig_hellman_prime_power(group, h, y, ell, e):
    p = group.p
    order = ell ** e
    x = mpz(0)
    gamma = powmod(h, order // ell, p)
    for k in range(e):
        hk = powmod(h, x, p)
        h_inv = invert(hk, p)
        yk = y * h_inv % p
        target = powmod(yk, order // ell ** (k + 1), p)
        d = bsgs_order(group, gamma, target, ell)
        x = (x + d * ell ** k) % order
    return x

def crt(residues):
    x = mpz(0)
    M = mpz(1)
    for r, m in residues:
        g = invert(M % m, m)
        t = (mpz(r) - x) * g % m
        x = x + M * t
        M = M * m
    return (x % M, M)

def small_prime_powers_of_cofactor(group, bound=100000):
    r = mpz(group.r)
    pps = []
    d = mpz(2)
    while d <= bound and d * d <= r:
        if r % d == 0:
            e = 0
            while r % d == 0:
                r //= d
                e += 1
            pps.append((d, e))
        d += 1
    return pps

class DecryptionOracle:

    def __init__(self, group, keys):
        self.group = group
        self.keys = keys

    def decrypt(self, A, B, U=None):
        p = self.group.p
        M = self.keys.threshold_decrypt(A % p, U=U)
        T = B % p * invert(M, p) % p
        return (M, T)

def recover_key(group, keys, verbose=False):
    oracle = DecryptionOracle(group, keys)
    pps = small_prime_powers_of_cofactor(group)
    residues = []
    modulus = mpz(1)
    t0 = time.perf_counter()
    for ell, e in pps:
        pe = mpz(ell) ** e
        h = element_of_order(group, pe)
        M, T = oracle.decrypt(h, mpz(1))
        x = pohlig_hellman_prime_power(group, h, M, mpz(ell), e)
        residues.append((x, pe))
        modulus *= pe
    x_mod, mod = crt(residues)
    if mod > group.q:
        s_rec = x_mod % group.q
    else:
        s_rec = x_mod
    t1 = time.perf_counter()
    return (s_rec, mod, residues, t1 - t0)

def recover_key_bruteforce(group, keys):
    t0 = time.perf_counter()
    acc = mpz(1)
    for s in range(int(group.q)):
        if acc == keys.K:
            return (mpz(s), time.perf_counter() - t0)
        acc = acc * group.g % group.p
    raise RuntimeError('not found')

def decrypt_selection(group, K, s, alpha, beta):
    p = group.p
    Ksigma = beta * invert(powmod(alpha, s, p), p) % p
    acc = mpz(1)
    for sigma in range(0, 1000):
        if acc == Ksigma:
            return sigma
        acc = acc * K % p
    return None
import secrets as _secrets
import copy as _copy
from eg.encrypt import Ballot as _Ballot, Contest as _Contest, Selection as _Selection

def make_confined_ballot(game, contest_oid, h):
    el = game.election
    K = game.pk
    vh = el.vuln
    idB = mpz(_secrets.randbits(256))
    HI = el.identifier_hash(idB, 0)
    ctx = VulnChallenge(vh, el.HE, K)
    proof = forge_range_I1(game.group, ctx, K, h, mpz(1), R=1)
    sel = _Selection(f'{contest_oid}-0', 0, h, mpz(1), proof, None, None)
    lp = forge_range_I1(game.group, ctx, K, h, mpz(1), R=1)
    con = _Contest(contest_oid, 900, [sel], 1, lp, h, mpz(1))
    return _Ballot(idB, 0, HI, [con], CxiB=None, xiB=None, object_id=contest_oid)

def adversary(game):
    v0 = [('c0', 0, 1, [1, 0])]
    v1 = [('c0', 0, 1, [0, 1])]
    game.OvoteLR('voter', v0, v1)
    pps = small_prime_powers_of_cofactor(game.group)
    spoil_keys = []
    for ell, e in pps:
        pe = mpz(ell) ** e
        h = element_of_order(game.group, pe)
        oid = f'spoil_{ell}_{e}'
        bal = make_confined_ballot(game, oid, h)
        accepted = game.Ocast(bal)
        if accepted:
            spoil_keys.append((oid, ell, e, h))
    board = game.Oboard()
    target = None
    for b in board:
        if b.object_id.startswith('voter#'):
            target = b
    tsel = target.contests[0].selections[0]
    _, _ = game.Otally()
    recs = game.Odecrypt_records()
    residues = []
    for oid, ell, e, h in spoil_keys:
        if (oid, 0) not in recs:
            continue
        A, B, M, T, t = recs[oid, 0]
        x = pohlig_hellman_prime_power(game.group, h, M, mpz(ell), e)
        residues.append((x, mpz(ell) ** e))
    if not residues:
        return _secrets.randbelow(2)
    x_mod, mod = crt(residues)
    if mod <= game.group.q:
        return _secrets.randbelow(2)
    s = x_mod % game.group.q
    if powmod(game.group.g, s, game.group.p) == game.pk:
        return 0
    return 1
