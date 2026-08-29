import secrets
import copy
from gmpy2 import mpz
from eg.encrypt import Ballot

def clone_with_fresh_id(pub_ballot, existing_ids):
    b = copy.deepcopy(pub_ballot)
    newid = mpz(secrets.randbits(256))
    while int(newid) in existing_ids:
        newid = mpz(secrets.randbits(256))
    b.idB = newid
    b.state = 'cast'
    return b

def adversary(game, target_contest='c0', target_option=0):
    v0 = [('c0', 0, 1, [1, 0])]
    v1 = [('c0', 0, 1, [0, 1])]
    game.OvoteLR('voter', v0, v1)
    board = game.Oboard()
    existing_ids = {int(b.idB) for b in board}
    victim = board[-1]
    copy_ballot = clone_with_fresh_id(victim, existing_ids)
    game.Ocast(copy_ballot)
    r, _ = game.Otally()
    t = r[target_contest, target_option]
    return 0 if t == 2 else 1
