from gmpy2 import mpz, powmod, invert, isqrt
DLOG_MAX_SIZE = 1000000

def dlog_linear(group, base, target, bound=DLOG_MAX_SIZE):
    p = group.p
    acc = mpz(1)
    for t in range(bound + 1):
        if acc == target:
            return t
        acc = acc * base % p
    raise OverflowError('computeCache: size is larger than max.')

def dlog_bsgs(group, base, target, bound):
    p = group.p
    m = int(isqrt(mpz(bound))) + 1
    table = {}
    e = mpz(1)
    for j in range(m):
        table.setdefault(e, j)
        e = e * base % p
    factor = invert(powmod(base, mpz(m), p), p)
    gamma = target % p
    for i in range(m + 1):
        if gamma in table:
            return i * m + table[gamma]
        gamma = gamma * factor % p
    raise OverflowError('bsgs: not found within bound')

def aggregate(ballots):
    agg = {}
    for b in ballots:
        for con in b.contests:
            for s in con.selections:
                key = (con.object_id, s.indo)
                A, B = agg.get(key, (mpz(1), mpz(1)))
                agg[key] = (A * s.alpha, B * s.beta)
    return agg

def tally_option(election, A, B, U=None, bound=DLOG_MAX_SIZE, method='linear', enforce_bound=True):
    group = election.group
    p = group.p
    A = A % p
    B = B % p
    M = election.keys.threshold_decrypt(A, U=U)
    T = B * invert(M, p) % p
    limit = bound if enforce_bound else 10 ** 9
    try:
        if method == 'bsgs':
            t = dlog_bsgs(group, election.K, T, limit)
        else:
            t = dlog_linear(group, election.K, T, limit)
    except OverflowError:
        t = None
    return (t, T, M)

def tally_records(election, ballots, U=None, bound=DLOG_MAX_SIZE, method='linear', enforce_bound=True):
    agg = aggregate(ballots)
    records = {}
    for key, (A, B) in agg.items():
        t, T, M = tally_option(election, A % election.group.p, B % election.group.p, U=U, bound=bound, method=method, enforce_bound=enforce_bound)
        records[key] = (A % election.group.p, B % election.group.p, M, T, t)
    return records

def full_tally(election, ballots, U=None, bound=DLOG_MAX_SIZE, method='linear', enforce_bound=True):
    records = tally_records(election, ballots, U=U, bound=bound, method=method, enforce_bound=enforce_bound)
    return {key: rec[4] for key, rec in records.items()}
