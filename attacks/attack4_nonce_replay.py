import time
from gmpy2 import mpz, powmod, invert
from eg.encrypt import Election
from eg.tally import dlog_linear

def decrypt_with_nonce(group, K, beta, xi):
    p = group.p
    Ksigma = beta * invert(powmod(K, xi % group.q, p), p) % p
    acc = mpz(1)
    for sigma in range(0, 8):
        if acc == Ksigma:
            return sigma
        acc = acc * K % p
    return None

def run_instance(group, keys, victim_vote, HE=b'shared-HE', patched=False, verbose=False):
    det = not patched
    ctx2 = Election(group, keys, HE=HE, mode='vuln', deterministic_idB=det)
    victim = ctx2.encrypt_ballot([('c0', 0, 1, [victim_vote, 1 - victim_vote])], object_id='voter-42')
    board_sel = victim.contests[0].selections[0]
    published_CxiB = (victim.CxiB[0], victim.CxiB[1], victim.CxiB[2], None)
    ctx1 = Election(group, keys, HE=HE, mode='vuln', deterministic_idB=True)
    idB = ctx1.gen_idB('voter-42')
    HI = ctx1.identifier_hash(idB, 0)
    out = ctx1.challenge_decrypt(HI, published_CxiB, [(0, 0), (0, 1)])
    if out is None:
        return None
    xiB, nonces = out
    xi00 = nonces[0, 0]
    recovered = decrypt_with_nonce(group, keys.K, board_sel.beta, xi00)
    return recovered

def demo_advantage(group, keys, trials=40, patched=False):
    import secrets as _s
    n0 = n1 = 0
    g1_0 = g1_1 = 0
    for t in range(trials):
        beta = t % 2
        rec = run_instance(group, keys, beta, patched=patched)
        guess = rec if rec in (0, 1) else _s.randbelow(2)
        if beta == 0:
            n0 += 1
            g1_0 += int(guess == 1)
        else:
            n1 += 1
            g1_1 += int(guess == 1)
    pr0 = g1_0 / max(n0, 1)
    pr1 = g1_1 / max(n1, 1)
    return abs(pr1 - pr0)
