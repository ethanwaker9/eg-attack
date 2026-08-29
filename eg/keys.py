from dataclasses import dataclass, field
from gmpy2 import mpz, powmod, invert

def _poly_eval(coeffs, x, q):
    acc = mpz(0)
    for c in reversed(coeffs):
        acc = (acc * x + c) % q
    return acc

def _lagrange(U, q):
    coeffs = {}
    for i in U:
        num = mpz(1)
        den = mpz(1)
        for l in U:
            if l == i:
                continue
            num = num * l % q
            den = den * ((l - i) % q) % q
        coeffs[i] = num * invert(den, q) % q
    return coeffs

@dataclass
class KeyCeremony:
    group: object
    n: int
    k: int
    s: mpz = mpz(0)
    K: mpz = mpz(0)
    shat: mpz = mpz(0)
    Khat: mpz = mpz(0)
    z: dict = field(default_factory=dict)
    zhat: dict = field(default_factory=dict)

    @classmethod
    def run(cls, group, n=1, k=1):
        q = group.q
        polys = [[group.rand_q() for _ in range(k)] for _ in range(n)]
        s = sum((polys[j][0] for j in range(n)), mpz(0)) % q
        K = powmod(group.g, s, group.p)
        z = {}
        for i in range(1, n + 1):
            z[i] = sum((_poly_eval(polys[j], mpz(i), q) for j in range(n)), mpz(0)) % q
        hpolys = [[group.rand_q() for _ in range(k)] for _ in range(n)]
        shat = sum((hpolys[j][0] for j in range(n)), mpz(0)) % q
        Khat = powmod(group.g, shat, group.p)
        zhat = {}
        for i in range(1, n + 1):
            zhat[i] = sum((_poly_eval(hpolys[j], mpz(i), q) for j in range(n)), mpz(0)) % q
        return cls(group, n, k, s, K, shat, Khat, z, zhat)

    def threshold_decrypt(self, A, U=None):
        if U is None:
            U = list(range(1, self.k + 1))
        lam = _lagrange([mpz(i) for i in U], self.group.q)
        M = mpz(1)
        for i in U:
            Mi = powmod(A, self.z[i], self.group.p)
            M = M * powmod(Mi, lam[mpz(i)], self.group.p) % self.group.p
        return M

    def threshold_decrypt_hat(self, A, U=None):
        if U is None:
            U = list(range(1, self.k + 1))
        lam = _lagrange([mpz(i) for i in U], self.group.q)
        M = mpz(1)
        for i in U:
            mi = powmod(A, self.zhat[i], self.group.p)
            M = M * powmod(mi, lam[mpz(i)], self.group.p) % self.group.p
        return M
