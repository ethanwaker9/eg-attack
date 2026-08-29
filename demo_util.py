def sh(x):
    v = int(x)
    if v < 0:
        return "-" + sh(-v)
    h = format(v, "x")
    if len(h) <= 20:
        return "0x" + h
    return "0x" + h[:8] + ".." + h[-8:] + " (" + str(v.bit_length()) + " bits)"
