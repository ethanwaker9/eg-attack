from gmpy2 import mpz, powmod
from eg.proofs import verify_range_spec, verify_range_vuln

def verify_selection(election, ballot, con, sel, subgroup_check, HI):
    ctx = election.chal_ctx(HI, con.indc, sel.indo)
    R = len(sel.proof.challenges) - 1
    if election.mode == 'vuln':
        return verify_range_vuln(election.group, ctx, election.K, sel.alpha, sel.beta, sel.proof, R, check_subgroup=subgroup_check)
    return verify_range_spec(election.group, ctx, election.K, sel.alpha, sel.beta, sel.proof, R, check_subgroup=subgroup_check)

def verify_contest_limit(election, ballot, con, subgroup_check, HI):
    ctx = election.chal_ctx(HI, con.indc, 0)
    R = len(con.limit_proof.challenges) - 1
    Abar = mpz(1)
    Bbar = mpz(1)
    for s in con.selections:
        Abar = Abar * s.alpha % election.group.p
        Bbar = Bbar * s.beta % election.group.p
    if election.mode == 'vuln':
        return verify_range_vuln(election.group, ctx, election.K, Abar, Bbar, con.limit_proof, R, check_subgroup=subgroup_check)
    return verify_range_spec(election.group, ctx, election.K, Abar, Bbar, con.limit_proof, R, check_subgroup=subgroup_check)

def verify_ballot(election, ballot, subgroup_check=None):
    if subgroup_check is None:
        subgroup_check = election.mode == 'spec'
    HI = election.identifier_hash(ballot.idB, ballot.style_index)
    if election.mode == 'spec' and HI != ballot.HI:
        return False
    for con in ballot.contests:
        for sel in con.selections:
            if not verify_selection(election, ballot, con, sel, subgroup_check, HI):
                return False
        if con.limit_proof is not None:
            if not verify_contest_limit(election, ballot, con, subgroup_check, HI):
                return False
    return True

class BallotBox:

    def __init__(self, election, subgroup_check=None, dedup_ciphertext=False):
        self.election = election
        self.ballots = []
        self.ids = set()
        self.subgroup_check = subgroup_check
        self.dedup_ciphertext = dedup_ciphertext

    def _ciphertext_fingerprint(self, ballot):
        parts = []
        for con in ballot.contests:
            for s in con.selections:
                parts.append((int(s.alpha), int(s.beta)))
        return tuple(parts)

    def valid(self, ballot):
        if int(ballot.idB) in self.ids:
            return False
        if self.dedup_ciphertext:
            fp = self._ciphertext_fingerprint(ballot)
            for b in self.ballots:
                if self._ciphertext_fingerprint(b) == fp:
                    return False
        return verify_ballot(self.election, ballot, subgroup_check=self.subgroup_check)

    def submit(self, ballot):
        if not self.valid(ballot):
            return False
        self.ballots.append(ballot)
        self.ids.add(int(ballot.idB))
        return True
