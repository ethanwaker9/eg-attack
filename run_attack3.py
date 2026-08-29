import time
from gmpy2 import mpz, powmod
from eg.groups import STANDARD, build_smooth_group, build_test_group
from eg.keys import KeyCeremony
from eg.bpriv import estimate_advantage
from attacks.attack3_subgroup_keyrec import (
    adversary, recover_key, recover_key_bruteforce, small_prime_powers_of_cofactor,
    element_of_order, pohlig_hellman_prime_power,
)
from demo_util import sh

SMOOTH = build_smooth_group(
    q_bits=48, smooth_primes=(2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37),
    p_bits=1024, seed=7,
)


def make_keys():
    return SMOOTH, KeyCeremony.run(SMOOTH, n=1, k=1)


def main():
    print("Attack A3  -  subgroup confinement key recovery   (flaws V4, V2, I4)")
    print("The adversary casts ciphertexts of small order, which a subgroup check")
    print("would reject, and recovers the trustee key from the published partial")
    print("decryptions using Pohlig-Hellman and the Chinese remainder theorem.")
    print()
    kc = KeyCeremony.run(SMOOTH, n=1, k=1)
    pps = small_prime_powers_of_cofactor(SMOOTH)
    print(f"  group: p={SMOOTH.p.bit_length()} bits, q={SMOOTH.q.bit_length()} bits, smooth cofactor")
    print("  [compute] joint public key K =", sh(kc.K))
    print("  [compute] confinement queries (one small prime power of the cofactor each):")
    for (l, e) in pps[:5]:
        pe = mpz(l) ** e
        h = element_of_order(SMOOTH, pe)
        M = powmod(h, kc.s, SMOOTH.p)
        x = pohlig_hellman_prime_power(SMOOTH, h, M, mpz(l), e)
        print(f"    order {int(l)}^{e}={str(int(pe)):<7}: M=h^s={sh(M):<28}"
              f" -> s mod {int(pe)} = {int(x)}")
    print(f"    ... ({len(pps)} queries in total)")
    s_rec, mod, residues, dt = recover_key(SMOOTH, kc)
    print("  [compute] CRT over all residues -> key candidate s~ =", sh(s_rec))
    print("  [compute] verify g^s~ == K :", powmod(SMOOTH.g, s_rec, SMOOTH.p) == kc.K,
          " -> trustee secret key recovered")
    print(f"  confinement queries: {len(pps)}   recovered key correct: {s_rec == kc.s}"
          f"   key recovery time: {dt*1000:.2f} ms")
    print()
    print("  regimes:")
    print(f"    standard 4096-bit prime : cofactor smooth part = 2  ->  1 key bit leaked")
    T = build_test_group()
    kct = KeyCeremony.run(T, n=1, k=1)
    s_bf, dtb = recover_key_bruteforce(T, kct)
    print(f"    test primes (q=65521)   : full key by search in {dtb*1000:.2f} ms, correct={s_bf == kct.s}")
    print()
    t0 = time.perf_counter()
    adv_v, _, _ = estimate_advantage(make_keys, adversary, trials=20, mode="vuln")
    adv_p, _, _ = estimate_advantage(make_keys, adversary, trials=20, mode="spec")
    dt = time.perf_counter() - t0
    print(f"BPRIV advantage over 20 trials:  unpatched={adv_v:.3f}   with fix={adv_p:.3f}")
    print(f"(elapsed {dt:.1f}s)")


if __name__ == "__main__":
    main()
