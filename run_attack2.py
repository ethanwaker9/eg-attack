import time
from eg.groups import STANDARD
from eg.keys import KeyCeremony
from eg.bpriv import BPRIVGame, estimate_advantage
from attacks.attack2_malleable_reencrypt import adversary, rerandomize_and_forge
from demo_util import sh


def make_keys():
    return STANDARD, KeyCeremony.run(STANDARD, n=1, k=1)


def trace():
    group, keys = make_keys()
    game = BPRIVGame(group, keys, beta=0, mode="vuln", dedup_ciphertext=True)
    game.OvoteLR("voter", [("c0", 0, 1, [1, 0])], [("c0", 0, 1, [0, 1])])
    board = game.Oboard()
    ids = {int(b.idB) for b in board}
    osel = board[-1].contests[0].selections[0]
    forged = rerandomize_and_forge(game, board[-1], ids)
    fsel = forged.contests[0].selections[0]
    c = fsel.proof.challenge_stored
    csum = sum(fsel.proof.challenges) % group.q
    print("  [compute] honest    ciphertext a,b   =", sh(osel.alpha), sh(osel.beta))
    print("  [compute] reencrypt ciphertext a',b'  =", sh(fsel.alpha), sh(fsel.beta),
          "(fresh, defeats weeding)")
    print("  [compute] forged Fiat-Shamir c        =", sh(c))
    print("  [compute] sum of branch challenges Sc =", sh(csum))
    print("  [compute]   verifier omits check c==Sc:", c == csum, "(yet the proof is accepted)")
    game.Ocast(forged)
    game.Otally()
    A, B, M, T, t = game.Odecrypt_records()[("c0", 0)]
    print("  [compute] decrypted option-0 count    =", t, "(honest 1 + replayed 1)")
    print()


def demo_one(beta):
    group, keys = make_keys()
    game = BPRIVGame(group, keys, beta=beta, mode="vuln", dedup_ciphertext=True)
    game.OvoteLR("voter", [("c0", 0, 1, [1, 0])], [("c0", 0, 1, [0, 1])])
    board = game.Oboard()
    ids = {int(b.idB) for b in board}
    forged = rerandomize_and_forge(game, board[-1], ids)
    accepted = game.Ocast(forged)
    r, _ = game.Otally()
    return accepted, r[("c0", 0)]


def main():
    print("Attack A2  -  malleable re-encryption replay   (flaws I1, V3)")
    print("The adversary re-randomizes the honest ballot into a fresh ciphertext")
    print("and forges a range proof, because the verifier omits the disjunctive")
    print("sum check. The fresh ciphertext defeats duplicate weeding.")
    print()
    trace()
    for beta in (0, 1):
        accepted, t = demo_one(beta)
        guess = 0 if t == 2 else 1
        print(f"  world beta={beta} (weeding on): forged accepted={accepted}, option-0 tally={t}  ->  guess {guess}")
    print()
    t0 = time.perf_counter()
    adv_no, _, _ = estimate_advantage(make_keys, adversary, trials=40, mode="vuln", dedup_ciphertext=False)
    adv_wd, _, _ = estimate_advantage(make_keys, adversary, trials=40, mode="vuln", dedup_ciphertext=True)
    adv_p, _, _ = estimate_advantage(make_keys, adversary, trials=40, mode="spec")
    dt = time.perf_counter() - t0
    print(f"BPRIV advantage over 40 trials:  no weeding={adv_no:.3f}   ciphertext weeding={adv_wd:.3f}   with fix={adv_p:.3f}")
    print(f"(elapsed {dt:.1f}s)")


if __name__ == "__main__":
    main()
