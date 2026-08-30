# Practical Ballot Privacy Attacks on ElectionGuard

This repository contains an implementation of the core
of [ElectionGuard](https://electionguard.vote/) together with four attacks that break its ballot privacy in
the sense of the BPRIV of [Bernhard et al.](https://ieeexplore.ieee.org/abstract/document/7163044) Each attack is a distinguisher
in the BPRIV game and is measured against both the unpatched behavior and the
fixed behavior

Our implementation follows the [repo](https://github.com/Election-Tech-Initiative/electionguard) and [spec](https://github.com/microsoft/electionguard/releases/download/v2.1/EG_Spec_2_1.pdf) as exponential ElGamal
encryption of selections, disjunctive Chaum-Pedersen range proofs of ballot
well formedness, homomorphic aggregation, and threshold decryption with a
Chaum--Pedersen proof. It uses the standard 4096 bit prime and the subgroup
order `q = 2**256 - 189`. 


## Content and Attacks
The `groups.py` contains group parameters (standard 4096-bit, smooth, test), `hashing.py` has keyed hash and the raw hash variant, `keys.py` has the threshold key ceremony, `proofs.py` contains range proof, honest prover, faithful and vulnerable verifier, forgers, `tally.py` has aggregation, threshold decryption, discrete log recovery, `verify.py` consists of ballot validation and the ballot box (the Valid predicate), `bpriv.py` has the BPRIV game with the four oracles and the proof simulator, `attacks/` has the four BPRIV adversaries.

| Attack | Script | Flaws | Mechanism |
|--------|--------|-------|-----------|
| A1 | `run_attack1.py` | I2, V6 | replay by transplanting a proof across identifiers |
| A2 | `run_attack2.py` | I1, V3 | replay by re-encryption and a forged proof; defeats weeding |
| A3 | `run_attack3.py` | V4, V2, I4 | subgroup confinement, key recovery by Pohlig-Hellman and CRT |
| A4 | `run_attack4.py` | V5, I6, I5 | cross context ballot nonce replay |

Attacks A1 and A2 distinguish through the tally result because a replayed ballot
carries the observed vote into the tallied box. Attack A3 recovers the trustee
key from the published partial decryptions and tests it against the public key,
a test no keyless simulator can pass, and then decrypts every ballot. Attack
A4 assumes two contexts that share the ballot data key and reuse identifiers,
and decrypts a target ballot through the challenge mechanism.


## Running the experiments

The requirements are Python 3.9, `gmpy2`, `matplotlib`, `numpy`. Each attack has its own script. Run them from this directory.
```
python3 run_attack1.py
python3 run_attack2.py
python3 run_attack3.py
python3 run_attack4.py
```
Or run all four in sequence:
```
python3 run_all.py
```
The measurements of our research are produced by:
```
python3 experiments/run_experiments.py all
python3 experiments/make_figures.py
```

## Notes on parameters
Attacks A1, A2, and A4 use the standard 4096 bit parameters. Attack A3 uses, in
addition, a 1024 bit prime with a smooth cofactor to demonstrate full key
recovery, which models an alternate parameter set whose cofactor smoothness was
not vetted, and the compiled test parameters with `q = 65521`. Under the
standard prime, A3 leaks one bit of the trustee key.
