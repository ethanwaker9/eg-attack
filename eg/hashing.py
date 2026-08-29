import hashlib
import hmac as _hmac
from gmpy2 import mpz

def b_int(x, nbytes):
    return int(x).to_bytes(nbytes, 'big')

def enc_p(x):
    return b_int(int(x) % (1 << 4096), 512)

def enc_q(x):
    return b_int(int(x) % (1 << 256), 32)

def _coerce_spec(item):
    if isinstance(item, bytes):
        return item
    if isinstance(item, str):
        return item.encode('utf-8')
    if isinstance(item, (int, mpz)):
        v = int(item)
        if 0 <= v < 1 << 256:
            return enc_q(v)
        return enc_p(v)
    if isinstance(item, (list, tuple)):
        return b''.join((_coerce_spec(i) for i in item))
    raise TypeError(str(type(item)))

class SpecHash:

    def __init__(self, group):
        self.group = group
        self.hp = hashlib.sha256(b'v2.1.1-parameter-base').digest()

    def H(self, key, *items):
        key_bytes = key if isinstance(key, (bytes, bytearray)) else _coerce_spec(key)
        msg = b''.join((_coerce_spec(i) for i in items))
        return _hmac.new(key_bytes, msg, hashlib.sha256).digest()

    def Hq(self, key, *items):
        d = self.H(key, *items)
        return mpz(int.from_bytes(d, 'big')) % self.group.q

class VulnHash:
    NULL = 'null'

    def __init__(self, group):
        self.group = group

    def _tok(self, item):
        if item is None:
            return self.NULL
        if isinstance(item, (int, mpz)):
            v = int(item)
            if v == 0:
                return self.NULL
            return str(v)
        if isinstance(item, bytes):
            if len(item) == 0:
                return self.NULL
            return item.hex()
        if isinstance(item, str):
            if item == '':
                return self.NULL
            return item
        if isinstance(item, (list, tuple)):
            if len(item) == 0:
                return self.NULL
            return '|'.join((self._tok(i) for i in item))
        raise TypeError(str(type(item)))

    def _digest(self, key, items):
        h = hashlib.sha256()
        h.update(b'|')
        parts = [key] + list(items)
        for it in parts:
            h.update(self._tok(it).encode('utf-8'))
            h.update(b'|')
        return h.digest()

    def H(self, key, *items):
        return self._digest(key, items)

    def Hq(self, key, *items):
        d = self._digest(key, items)
        return mpz(int.from_bytes(d, 'big')) % self.group.q
