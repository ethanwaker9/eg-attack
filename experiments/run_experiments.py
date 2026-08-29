import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import os
import csv
import time
import statistics
from gmpy2 import mpz, powmod
from eg.groups import STANDARD, build_smooth_group, build_test_group, _factorize
from eg.keys import KeyCeremony
from eg.encrypt import Election
from eg.verify import verify_ballot
from eg.bpriv import BPRIVGame, estimate_advantage
from attacks import attack1_replay_transplant as A1
from attacks import attack2_malleable_reencrypt as A2
from attacks import attack3_subgroup_keyrec as A3
from attacks import attack4_nonce_replay as A4
DATA = os.path.join(os.path.dirname(__file__), '..', 'data')
os.makedirs(DATA, exist_ok=True)

def _write(name, header, rows):
    path = os.path.join(DATA, name)
    with open(path, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    print('wrote', name, len(rows), 'rows')

def timeit(fn, repeats=5):
    ts = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn()
        ts.append(time.perf_counter() - t0)
    return statistics.median(ts)

def exp_advantage(trials=60):
    rows = []
    Gs = build_smooth_group(q_bits=48, smooth_primes=(2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37), p_bits=1024, seed=7)

    def mk_std():
        return (STANDARD, KeyCeremony.run(STANDARD, n=1, k=1))

    def mk_smooth():
        return (Gs, KeyCeremony.run(Gs, n=1, k=1))
    for name, adv, mk in [('A1', A1.adversary, mk_std), ('A2', A2.adversary, mk_std)]:
        av, p0, p1 = estimate_advantage(mk, adv, trials=trials, mode='vuln')
        avp, *_ = estimate_advantage(mk, adv, trials=trials, mode='spec')
        rows.append([name, f'{av:.3f}', f'{avp:.3f}', trials])
    av, p0, p1 = estimate_advantage(mk_smooth, A3.adversary, trials=max(20, trials // 3), mode='vuln')
    avp, *_ = estimate_advantage(mk_smooth, A3.adversary, trials=max(20, trials // 3), mode='spec')
    rows.append(['A3', f'{av:.3f}', f'{avp:.3f}', max(20, trials // 3)])
    kc = KeyCeremony.run(STANDARD, n=1, k=1)
    pr = A4.demo_advantage(STANDARD, kc, trials=max(20, trials // 2), patched=False)
    prp = A4.demo_advantage(STANDARD, kc, trials=max(20, trials // 2), patched=True)
    rows.append(['A4', f'{pr:.3f}', f'{prp:.3f}', trials])
    _write('e_advantage.csv', ['attack', 'adv_vuln', 'adv_patched', 'trials'], rows)

def exp_dedup(trials=40):
    rows = []

    def mk():
        return (STANDARD, KeyCeremony.run(STANDARD, n=1, k=1))
    for name, adv in [('A1', A1.adversary), ('A2', A2.adversary)]:
        a_no, *_ = estimate_advantage(mk, adv, trials=trials, mode='vuln', dedup_ciphertext=False)
        a_dd, *_ = estimate_advantage(mk, adv, trials=trials, mode='vuln', dedup_ciphertext=True)
        rows.append([name, f'{a_no:.3f}', f'{a_dd:.3f}'])
    _write('e_dedup.csv', ['attack', 'adv_no_weeding', 'adv_ciphertext_weeding'], rows)

def exp_size():
    rows = []
    kc = KeyCeremony.run(STANDARD, n=1, k=1)
    el = Election(STANDARD, kc, mode='vuln')
    for n in [1, 2, 4, 8, 16, 32, 64, 128]:
        ballots = [el.encrypt_ballot([('c0', 0, 1, [i % 2, 1 - i % 2])], object_id=f'b{i}') for i in range(n)]

        def verify_all():
            for b in ballots:
                verify_ballot(el, b)
        tv = timeit(verify_all, repeats=3)
        game = BPRIVGame(STANDARD, kc, beta=0, mode='vuln')
        for i in range(n):
            game.OvoteLR(f'h{i}', [('c0', 0, 1, [i % 2, 1 - i % 2])], [('c0', 0, 1, [1 - i % 2, i % 2])])
        t_a1 = timeit(lambda: _attack_ops_A1(game), repeats=5)
        rows.append([n, f'{tv * 1000:.3f}', f'{t_a1 * 1000:.4f}'])
    _write('e_size.csv', ['n_voters', 'honest_verify_ms', 'attack_construct_ms'], rows)

def _attack_ops_A1(game):
    board = game.Oboard()
    ids = {int(b.idB) for b in board}
    A1.clone_with_fresh_id(board[-1], ids)

def exp_forge_R():
    rows = []
    kc = KeyCeremony.run(STANDARD, n=1, k=1)
    el = Election(STANDARD, kc, mode='vuln')
    from eg.proofs import VulnChallenge, forge_range_I1
    K = kc.K
    ctx = VulnChallenge(el.vuln, el.HE, K)
    alpha = powmod(STANDARD.g, mpz(3), STANDARD.p)
    beta = powmod(K, mpz(5), STANDARD.p)
    for R in [1, 2, 3, 5, 8, 13, 21, 34]:
        t = timeit(lambda: forge_range_I1(STANDARD, ctx, K, alpha, beta, R), repeats=5)
        size = 2 * (R + 1) * 32
        rows.append([R, f'{t * 1000:.4f}', size])
    _write('e_forge_R.csv', ['R', 'forge_ms', 'proof_bytes'], rows)

def exp_recovery():
    import time as _t
    G = build_smooth_group(q_bits=64, smooth_primes=(2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97), p_bits=1024, seed=101)
    kc = KeyCeremony.run(G, n=1, k=1)
    pps = sorted(A3.small_prime_powers_of_cofactor(G, bound=200), key=lambda x: int(x[0]))
    rows = []
    residues = []
    cum_time = 0.0
    modulus = mpz(1)
    q_bits = G.q.bit_length()
    for ell, e in pps:
        pe = mpz(ell) ** e
        t0 = _t.perf_counter()
        h = A3.element_of_order(G, pe)
        M = powmod(h, kc.s, G.p)
        x = A3.pohlig_hellman_prime_power(G, h, M, mpz(ell), e)
        cum_time += _t.perf_counter() - t0
        residues.append((x, pe))
        modulus *= pe
        bits = mpz(modulus).bit_length()
        full = int(modulus > G.q)
        rows.append([int(ell), e, len(residues), bits, q_bits, f'{cum_time * 1000:.3f}', full])
    _write('e_recovery.csv', ['ell', 'e', 'queries', 'recovered_bits', 'q_bits', 'cum_ms', 'full'], rows)

def exp_regimes():
    rows = []
    r = STANDARD.r
    f = _factorize(mpz(2) ** 20) if False else None
    small2 = 1
    rr = STANDARD.r
    while rr % 2 == 0:
        small2 += 1
        rr //= 2
    rows.append(['standard-4096', STANDARD.p.bit_length(), STANDARD.q.bit_length(), '1', 'subgroup-confinement (order 2)'])
    G = build_smooth_group(q_bits=48, smooth_primes=(2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37), p_bits=1024, seed=7)
    kc = KeyCeremony.run(G, n=1, k=1)
    s_rec, mod, res, dt = A3.recover_key(G, kc)
    rows.append(['smooth-alt-1024', G.p.bit_length(), G.q.bit_length(), str(G.q.bit_length()) if s_rec == kc.s else '0', f'subgroup-confinement+CRT ({dt * 1000:.2f} ms)'])
    T = build_test_group()
    kct = KeyCeremony.run(T, n=1, k=1)
    s_bf, dtb = A3.recover_key_bruteforce(T, kct)
    rows.append(['test-primes', T.p.bit_length(), T.q.bit_length(), str(T.q.bit_length()) if s_bf == kct.s else '0', f'brute-force DL ({dtb * 1000:.2f} ms)'])
    _write('e_regimes.csv', ['regime', 'p_bits', 'q_bits', 'key_bits_recovered', 'method'], rows)
if __name__ == '__main__':
    import sys
    which = sys.argv[1] if len(sys.argv) > 1 else 'all'
    t0 = time.perf_counter()
    if which in ('all', 'adv'):
        exp_advantage()
    if which in ('all', 'dedup'):
        exp_dedup()
    if which in ('all', 'size'):
        exp_size()
    if which in ('all', 'forge'):
        exp_forge_R()
    if which in ('all', 'recovery'):
        exp_recovery()
    if which in ('all', 'regimes'):
        exp_regimes()
    print(f'experiments done in {time.perf_counter() - t0:.1f}s')
