import copy
from gmpy2 import mpz, powmod, invert
from eg.encrypt import Election, Ballot, Contest, Selection
from eg.verify import BallotBox
from eg.tally import full_tally, tally_records

def publish_ballot(ballot):
    pcons = []
    for con in ballot.contests:
        psel = [Selection(s.object_id, s.indo, s.alpha, s.beta, s.proof, None, None) for s in con.selections]
        pc = Contest(con.object_id, con.indc, psel, con.limit, con.limit_proof, con.Abar, con.Bbar)
        pcons.append(pc)
    pub = Ballot(ballot.idB, ballot.style_index, ballot.HI, pcons, CxiB=(ballot.CxiB[0], ballot.CxiB[1], ballot.CxiB[2], None) if ballot.CxiB else None, xiB=None, state=ballot.state, object_id=ballot.object_id)
    return pub

class BPRIVGame:

    def __init__(self, group, keys, beta, mode='vuln', subgroup_check=None, dedup_ciphertext=False, U=None, deterministic_idB=None):
        self.group = group
        self.keys = keys
        self.beta = beta
        self.U = U
        kw = {}
        if deterministic_idB is not None:
            kw['deterministic_idB'] = deterministic_idB
        self.election = Election(group, keys, mode=mode, **kw)
        self.BB0 = BallotBox(self.election, subgroup_check=subgroup_check, dedup_ciphertext=dedup_ciphertext)
        self.BB1 = BallotBox(self.election, subgroup_check=subgroup_check, dedup_ciphertext=dedup_ciphertext)
        self.pk = keys.K
        self.tallied = False

    def OvoteLR(self, vid, v0, v1):
        b0 = self.election.encrypt_ballot(v0, object_id=f'{vid}#0')
        b1 = self.election.encrypt_ballot(v1, object_id=f'{vid}#1')
        target = self.BB1 if self.beta == 1 else self.BB0
        if not target.valid(b1 if self.beta == 1 else b0):
            return False
        self.BB0.submit(b0)
        self.BB1.submit(b1)
        return True

    def Ocast(self, ballot):
        target = self.BB1 if self.beta == 1 else self.BB0
        if not target.valid(ballot):
            return False
        self.BB0.submit(ballot)
        self.BB1.submit(ballot)
        return True

    def Oboard(self):
        box = self.BB1 if self.beta == 1 else self.BB0
        return [publish_ballot(b) for b in box.ballots]

    def Otally(self):
        bound = len(self.BB0.ballots) + 2
        real = tally_records(self.election, self.BB0.ballots, U=self.U, bound=bound)
        r = {key: rec[4] for key, rec in real.items()}
        if self.beta == 0:
            self.records = real
        else:
            self.records = self._sim_records(r)
        return (r, ('proof', r))

    def _sim_records(self, r):
        from eg.tally import aggregate
        p = self.group.p
        skfake = self.group.rand_q()
        agg = aggregate(self.BB1.ballots)
        sim = {}
        for key, (A, B) in agg.items():
            A = A % p
            B = B % p
            M = powmod(A, skfake, p)
            T = B * invert(M, p) % p
            sim[key] = (A, B, M, T, r.get(key))
        return sim

    def Odecrypt_records(self):
        return self.records

def estimate_advantage(make_keys, adversary, trials=200, **game_kwargs):
    import random
    p1_given0 = 0
    p1_given1 = 0
    n0 = n1 = 0
    for t in range(trials):
        beta = t % 2
        group, keys = make_keys()
        game = BPRIVGame(group, keys, beta=beta, **game_kwargs)
        guess = adversary(game)
        if beta == 0:
            p1_given0 += int(guess == 1)
            n0 += 1
        else:
            p1_given1 += int(guess == 1)
            n1 += 1
    pr0 = p1_given0 / max(n0, 1)
    pr1 = p1_given1 / max(n1, 1)
    return (abs(pr1 - pr0), pr0, pr1)
