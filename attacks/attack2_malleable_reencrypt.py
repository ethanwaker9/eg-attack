import secrets
import copy
from gmpy2 import mpz, powmod
from eg.proofs import VulnChallenge, forge_range_I1

def rerandomize_and_forge(game, pub_ballot, existing_ids):
    el = game.election
    g, p = (game.group.g, game.group.p)
    K = game.pk
    vh = el.vuln
    b = copy.deepcopy(pub_ballot)
    b.idB = mpz(secrets.randbits(256))
    while int(b.idB) in existing_ids:
        b.idB = mpz(secrets.randbits(256))
    b.state = 'cast'
    for con in b.contests:
        Abar = mpz(1)
        Bbar = mpz(1)
        for s in con.selections:
            r = game.group.rand_q()
            s.alpha = s.alpha * powmod(g, r, p) % p
            s.beta = s.beta * powmod(K, r, p) % p
            R = len(s.proof.challenges) - 1
            ctx = VulnChallenge(vh, el.HE, K)
            s.proof = forge_range_I1(game.group, ctx, K, s.alpha, s.beta, R)
            Abar = Abar * s.alpha % p
            Bbar = Bbar * s.beta % p
        Rl = len(con.limit_proof.challenges) - 1
        ctx = VulnChallenge(vh, el.HE, K)
        con.limit_proof = forge_range_I1(game.group, ctx, K, Abar, Bbar, Rl)
        con.Abar, con.Bbar = (Abar, Bbar)
    return b

def adversary(game, target_contest='c0', target_option=0):
    v0 = [('c0', 0, 1, [1, 0])]
    v1 = [('c0', 0, 1, [0, 1])]
    game.OvoteLR('voter', v0, v1)
    board = game.Oboard()
    existing_ids = {int(b.idB) for b in board}
    forged = rerandomize_and_forge(game, board[-1], existing_ids)
    game.Ocast(forged)
    r, _ = game.Otally()
    t = r[target_contest, target_option]
    return 0 if t == 2 else 1
