from dataclasses import dataclass
from gmpy2 import mpz, powmod, invert

@dataclass
class RangeProof:
    challenges: list
    responses: list
    commitments: list = None
    challenge_stored: object = None

class SpecChallenge:

    def __init__(self, spec_hash, HI, indc, indo):
        self.h = spec_hash
        self.HI = HI
        self.indc = indc
        self.indo = indo

    def challenge(self, alpha, beta, coms):
        flat = []
        for a, b in coms:
            flat += [a, b]
        return self.h.Hq(self.HI, 36, self.indc, self.indo, alpha, beta, *flat)

class VulnChallenge:

    def __init__(self, vuln_hash, HE, K):
        self.h = vuln_hash
        self.HE = HE
        self.K = K

    def challenge(self, alpha, beta, coms):
        flat = []
        for a, b in coms:
            flat += [a, b]
        return self.h.Hq(self.HE, 'range', self.K, alpha, beta, *flat)

def _recompute_commitments(group, K, alpha, beta, proof, R):
    p, q = (group.p, group.q)
    coms = []
    for j in range(R + 1):
        cj = proof.challenges[j]
        vj = proof.responses[j]
        aj = powmod(group.g, vj, p) * powmod(alpha, cj, p) % p
        wj = (vj - mpz(j) * cj) % q
        bj = powmod(K, wj, p) * powmod(beta, cj, p) % p
        coms.append((aj, bj))
    return coms

def prove_range(group, chal_ctx, K, alpha, beta, xi, ell, R):
    p, q = (group.p, group.q)
    us = [group.rand_q() for _ in range(R + 1)]
    cs = [None] * (R + 1)
    coms = [None] * (R + 1)
    for j in range(R + 1):
        if j == ell:
            coms[j] = (powmod(group.g, us[j], p), powmod(K, us[j], p))
        else:
            cs[j] = group.rand_q()
            tj = (us[j] + (mpz(ell) - j) * cs[j]) % q
            coms[j] = (powmod(group.g, us[j], p), powmod(K, tj, p))
    c = chal_ctx.challenge(alpha, beta, coms)
    csum_others = sum((cs[j] for j in range(R + 1) if j != ell), mpz(0)) % q
    cs[ell] = (c - csum_others) % q
    vs = [(us[j] - cs[j] * xi) % q for j in range(R + 1)]
    pr = RangeProof(cs, vs, coms)
    pr.challenge_stored = c
    return pr

def verify_range_spec(group, chal_ctx, K, alpha, beta, proof, R, check_subgroup=True):
    p, q = (group.p, group.q)
    if check_subgroup:
        if not (group.in_subgroup(alpha) and group.in_subgroup(beta)):
            return False
    for j in range(R + 1):
        if not (0 <= proof.challenges[j] < q and 0 <= proof.responses[j] < q):
            return False
    coms = _recompute_commitments(group, K, alpha, beta, proof, R)
    c = chal_ctx.challenge(alpha, beta, coms)
    if c != sum(proof.challenges, mpz(0)) % q:
        return False
    return True

def verify_range_vuln(group, chal_ctx, K, alpha, beta, proof, R, check_subgroup=False):
    p, q = (group.p, group.q)
    if check_subgroup:
        if not (group.in_subgroup(alpha) and group.in_subgroup(beta)):
            return False
    for j in range(R + 1):
        if not (0 <= proof.challenges[j] < q and 0 <= proof.responses[j] < q):
            return False
    coms = _recompute_commitments(group, K, alpha, beta, proof, R)
    c = chal_ctx.challenge(alpha, beta, coms)
    return c == proof.challenge_stored

def forge_range_I1(group, chal_ctx, K, alpha, beta, R):
    cs = [group.rand_q() for _ in range(R + 1)]
    vs = [group.rand_q() for _ in range(R + 1)]
    proof = RangeProof(cs, vs)
    coms = _recompute_commitments(group, K, alpha, beta, proof, R)
    c = chal_ctx.challenge(alpha, beta, coms)
    proof.challenge_stored = c
    proof.commitments = coms
    return proof

def forge_range_V2(group, chal_ctx, K, alpha, beta):
    return forge_range_I1(group, chal_ctx, K, alpha, beta, R=0)
