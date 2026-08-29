import secrets
from dataclasses import dataclass, field
from gmpy2 import mpz, powmod
from eg.hashing import SpecHash, VulnHash
from eg.proofs import SpecChallenge, VulnChallenge, prove_range

@dataclass
class Selection:
    object_id: str
    indo: int
    alpha: mpz
    beta: mpz
    proof: object
    sigma: int = None
    xi: mpz = None

@dataclass
class Contest:
    object_id: str
    indc: int
    selections: list
    limit: int
    limit_proof: object = None
    Abar: mpz = None
    Bbar: mpz = None

@dataclass
class Ballot:
    idB: mpz
    style_index: int
    HI: object
    contests: list
    CxiB: tuple = None
    xiB: mpz = None
    state: str = 'cast'
    object_id: str = ''

class Election:

    def __init__(self, group, keys, HE=b'HE-extended-base', mode='vuln', deterministic_idB=False):
        self.group = group
        self.keys = keys
        self.K = keys.K
        self.Khat = keys.Khat
        self.HE = HE
        self.mode = mode
        self.deterministic_idB = deterministic_idB
        self.spec = SpecHash(group)
        self.vuln = VulnHash(group)

    def _hash(self):
        return self.vuln if self.mode == 'vuln' else self.spec

    def gen_idB(self, object_id):
        if self.deterministic_idB:
            h = self._hash().H(self.HE, 'idB', object_id)
            return mpz(int.from_bytes(h, 'big')) % (mpz(1) << 256)
        return mpz(secrets.randbits(256))

    def identifier_hash(self, idB, style_index):
        h = self._hash()
        d = h.H(self.HE, 32, style_index, idB)
        return mpz(int.from_bytes(d, 'big')) % (mpz(1) << 256)

    def nonce(self, HI, indc, indo, xiB):
        return self._hash().Hq(HI, 33, indc, indo, xiB)

    def chal_ctx(self, HI, indc, indo):
        if self.mode == 'vuln':
            return VulnChallenge(self.vuln, self.HE, self.K)
        return SpecChallenge(self.spec, HI, indc, indo)

    def encrypt_selection(self, HI, indc, indo, sigma, xi, R=1, object_id=''):
        p = self.group.p
        alpha = powmod(self.group.g, xi, p)
        beta = powmod(self.K, (mpz(sigma) + xi) % self.group.q, p) % p
        ctx = self.chal_ctx(HI, indc, indo)
        proof = prove_range(self.group, ctx, self.K, alpha, beta, xi, ell=sigma, R=R)
        return Selection(object_id, indo, alpha, beta, proof, sigma, xi)

    def encrypt_ballot(self, votes, object_id, xiB=None, style_index=0, R=1):
        if xiB is None:
            xiB = self.group.rand_q()
        idB = self.gen_idB(object_id)
        HI = self.identifier_hash(idB, style_index)
        contests = []
        for coid, indc, limit, sigmas in votes:
            sels = []
            for indo, sigma in enumerate(sigmas):
                xi = self.nonce(HI, indc, indo, xiB)
                sels.append(self.encrypt_selection(HI, indc, indo, sigma, xi, R=R, object_id=f'{coid}-{indo}'))
            contests.append(Contest(coid, indc, sels, limit))
        b = Ballot(idB, style_index, HI, contests, xiB=xiB, object_id=object_id)
        self._encrypt_ballot_nonce(b)
        self._contest_limit_proofs(b)
        return b

    def _contest_limit_proofs(self, ballot):
        p, q = (self.group.p, self.group.q)
        for con in ballot.contests:
            Abar = mpz(1)
            Bbar = mpz(1)
            xisum = mpz(0)
            ssum = 0
            for s in con.selections:
                Abar = Abar * s.alpha % p
                Bbar = Bbar * s.beta % p
                xisum = (xisum + s.xi) % q
                ssum += int(s.sigma)
            ctx = self.chal_ctx(ballot.HI, con.indc, 0)
            con.Abar, con.Bbar = (Abar, Bbar)
            con.limit_proof = prove_range(self.group, ctx, self.K, Abar, Bbar, xisum, ell=ssum, R=con.limit)

    def verify_nonce_proof(self, HI, CxiB):
        alphaB, C1, (cB, vB), _ = CxiB
        g, p = (self.group.g, self.group.p)
        aB = powmod(g, vB, p) * powmod(alphaB, cB, p) % p
        return cB == self._hash().Hq(HI, 35, aB, alphaB, C1)

    def challenge_decrypt(self, HI, CxiB, indc_indo_list):
        alphaB, C1, proof, _ = CxiB
        if not self.verify_nonce_proof(HI, CxiB):
            return None
        betaB = self.keys.threshold_decrypt_hat(alphaB)
        h = self._hash().H(HI, 34, alphaB, betaB)
        k1 = self._hash().H(h, 'ballot nonce')
        keystream = int.from_bytes(k1, 'big') % (1 << 256)
        xiB = mpz(int(C1) ^ keystream)
        nonces = {}
        for indc, indo in indc_indo_list:
            nonces[indc, indo] = self.nonce(HI, indc, indo, xiB)
        return (xiB, nonces)

    def _encrypt_ballot_nonce(self, ballot):
        g, p, q = (self.group.g, self.group.p, self.group.q)
        xhat = self.group.rand_q()
        alphaB = powmod(g, xhat, p)
        betaB = powmod(self.Khat, xhat, p)
        h = self._hash().H(ballot.HI, 34, alphaB, betaB)
        k1 = self._hash().H(h, 'ballot nonce')
        keystream = int.from_bytes(k1, 'big')
        C1 = int(ballot.xiB) ^ keystream % (mpz(1) << 256)
        uB = self.group.rand_q()
        aB = powmod(g, uB, p)
        cB = self._hash().Hq(ballot.HI, 35, aB, alphaB, C1)
        vB = (uB - cB * xhat) % q
        ballot.CxiB = (alphaB, C1, (cB, vB), betaB)
