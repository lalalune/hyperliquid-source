from compare import Path, callee, compare, im, location, witness

search = callee(witness(0x3c48622, "call"))
reference = callee(witness(0x3c488fa, "call"), True)
pool = {}
for site, op, size in [
    (0x3c0f9ac, "movq", 16), (0x3c0f9b8, "movapd", 16),
    (0x3c0f9ed, "addsd", 8), (0x1575c48, "xorpd", 16),
    (0x44891be, "movsd", 8),
]:
    addr = witness(site, op)
    pool[im.get(addr, size)] = addr


def resolve(kind, label, sec, data, add):
    assert add == -4
    if kind == 4:
        assert "smallmap6search" in label
        return search
    if kind == 9:
        assert "band12reference_px" in label
        return reference
    if sec.startswith(".rodata.cst"):
        return pool[data[:int(sec.removeprefix(".rodata.cst"))]]
    assert sec.startswith(".data.rel.ro.") and data[8:] == im.get(location+8, 16)
    return location


compare(Path(__file__).resolve().parent.parent, "b9", 0x3c0fe80, 0x3c0fffb, resolve)
