import time
from eg.groups import STANDARD
from eg.keys import KeyCeremony
from eg.bpriv import BPRIVGame, estimate_advantage
from attacks.attack1_replay_transplant import adversary, clone_with_fresh_id
from demo_util import sh


def make_keys():
    return STANDARD, KeyCeremony.run(STANDARD, n=1, k=1)


def trace():
    group, keys = make_keys()
    game = BPRIVGame(group, keys, beta=0, mode="vuln")
    game.OvoteLR("voter", [("c0", 0, 1, [1, 0])], [("c0", 0, 1, [0, 1])])
    board = game.Oboard()
    victim = board[-1]
    vsel = victim.contests[0].selections[0]
    print("  [compute] joint public key K       =", sh(keys.K))
    print("  [compute] honest ballot id_B        =", sh(victim.idB))
    print("  [compute]   selection ciphertext a  =", sh(vsel.alpha))
    print("  [compute]   selection ciphertext b  =", sh(vsel.beta))
    print("  [compute]   range-proof challenge   =", sh(vsel.proof.challenge_stored))
    ids = {int(b.idB) for b in board}
    copy = clone_with_fresh_id(victim, ids)
    csel = copy.contests[0].selections[0]
    same = csel.proof.challenge_stored == vsel.proof.challenge_stored
    print("  [compute] forged copy id_B'         =", sh(copy.idB), " (fresh, differs from id_B)")
    print("  [compute]   copy challenge          =", sh(csel.proof.challenge_stored),
          "(equals honest:", str(same) + ")")
    game.Ocast(copy)
    game.Otally()
    A, B, M, T, t = game.Odecrypt_records()[("c0", 0)]
    print("  [compute] tally aggregate A         =", sh(A))
    print("  [compute] tally aggregate B         =", sh(B))
    print("  [compute] decrypted option-0 count  =", t, "(honest 1 + replayed 1)")
    print()


def demo_one(beta):
    group, keys = make_keys()
    game = BPRIVGame(group, keys, beta=beta, mode="vuln")
    game.OvoteLR("voter", [("c0", 0, 1, [1, 0])], [("c0", 0, 1, [0, 1])])
    board = game.Oboard()
    ids = {int(b.idB) for b in board}
    copy = clone_with_fresh_id(board[-1], ids)
    accepted = game.Ocast(copy)
    r, _ = game.Otally()
    return accepted, r[("c0", 0)]


def main():
    print("Attack A1  -  replay by proof transplant   (flaws I2, V6)")
    print("The adversary copies an honest ballot under a fresh identifier and")
    print("casts it; the implementation binds the range proof to H_E and the")
    print("public key, not to the ballot identifier, so the copy verifies.")
    print()
    trace()
    for beta in (0, 1):
        accepted, t = demo_one(beta)
        guess = 0 if t == 2 else 1
        print(f"  world beta={beta}: copy accepted={accepted}, option-0 tally={t}  ->  guess {guess}")
    print()
    t0 = time.perf_counter()
    adv_v, _, _ = estimate_advantage(make_keys, adversary, trials=60, mode="vuln")
    adv_p, _, _ = estimate_advantage(make_keys, adversary, trials=60, mode="spec")
    dt = time.perf_counter() - t0
    print(f"BPRIV advantage over 60 trials:  unpatched={adv_v:.3f}   with fix={adv_p:.3f}")
    print(f"(elapsed {dt:.1f}s)")


if __name__ == "__main__":
    main()
