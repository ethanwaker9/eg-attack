import time
from eg.groups import STANDARD
from eg.keys import KeyCeremony
from eg.encrypt import Election
from attacks.attack4_nonce_replay import run_instance, demo_advantage, decrypt_with_nonce
from demo_util import sh


def trace(keys):
    HE = b"shared-HE"
    ctx2 = Election(STANDARD, keys, HE=HE, mode="vuln", deterministic_idB=True)
    victim = ctx2.encrypt_ballot([("c0", 0, 1, [1, 0])], object_id="voter-42")
    aB, C1, piB, _ = victim.CxiB
    print("  [compute] object_id 'voter-42' -> id_B  =", sh(victim.idB))
    print("  [compute]   true ballot nonce xi_B       =", sh(victim.xiB))
    print("  [compute]   nonce ciphertext alpha_B     =", sh(aB))
    print("  [compute]   nonce ciphertext C_1         =", sh(C1))
    ctx1 = Election(STANDARD, keys, HE=HE, mode="vuln", deterministic_idB=True)
    idB = ctx1.gen_idB("voter-42")
    HI = ctx1.identifier_hash(idB, 0)
    xiB, nonces = ctx1.challenge_decrypt(HI, (aB, C1, piB, None), [(0, 0), (0, 1)])
    print("  [compute] 2nd context re-derives id_B    =", sh(idB),
          "(equals target:", str(idB == victim.idB) + ")")
    print("  [compute] challenge decryption -> xi_B   =", sh(xiB),
          "(equals target:", str(xiB == victim.xiB) + ")")
    print("  [compute] derived selection nonce xi_0,0 =", sh(nonces[(0, 0)]))
    sigma = decrypt_with_nonce(STANDARD, keys.K, victim.contests[0].selections[0].beta, nonces[(0, 0)])
    print("  [compute] decrypted option-0 vote        =", sigma, "(target voted 1)")
    print()


def main():
    print("Attack A4  -  cross-context ballot nonce replay   (flaws V5, I6, I5)")
    print("Two contexts share the ballot data key and extended base hash. The")
    print("nonce proof binds only alpha_B, so a copied nonce ciphertext verifies")
    print("in the second context, and the challenge decryption reveals the target")
    print("ballot nonce, which decrypts the target ballot.")
    print()
    kc = KeyCeremony.run(STANDARD, n=1, k=1)
    trace(kc)
    for v in (0, 1):
        rec = run_instance(STANDARD, kc, v)
        print(f"  target voted {v}  ->  adversary recovered vote = {rec}")
    print()
    t0 = time.perf_counter()
    adv_v = demo_advantage(STANDARD, kc, trials=40, patched=False)
    adv_p = demo_advantage(STANDARD, kc, trials=40, patched=True)
    dt = time.perf_counter() - t0
    print(f"BPRIV advantage over 40 trials:  unpatched={adv_v:.3f}   with fix={adv_p:.3f}")
    print(f"(elapsed {dt:.1f}s)")


if __name__ == "__main__":
    main()
