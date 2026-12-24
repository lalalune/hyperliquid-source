from compare import Path, callee, compare, dyn, im, metadata, md, witness

for site in (0x447a639, 0x447fa5e):
    assert witness(site, "call") == 0x4525f90
pool = {}
for site, op, size in [
    (0x50beb79, "punpckldq", 16), (0x50beb81, "subpd", 16),
    (0x38b7868, "divsd", 8), (0x38b787c, "ucomisd", 8),
    (0x38b7820, "movsd", 8), (0x38b7430, "movsd", 8),
    (0x4527932, "lea", 56),
]:
    addr = witness(site, op)
    pool[im.get(addr, size)] = addr
locations = dict(metadata(s) for s in (0x42051bd, 0x4525f81))
calls = {
    "average7elapsed": callee(witness(0x38b7832, "call"), True),
    "fma": callee(witness(0x38b78e8, "call"), True),
    "unwrap_failed": callee(witness(0x42051c4, "call"), True),
    "panic_const_sub_overflow": callee(witness(0x4525f88, "call"), True),
}
wrapper = dyn[calls["fma"]][1]
callee(witness(wrapper + 4, "mov"), True)
assert im.get(wrapper + 11, 2) == b"\xff\xd0"


def resolve(kind, label, sec, data):
    if kind == 9:
        slot, = [a for key, a in calls.items() if key in label]
        return slot
    assert kind == 2
    if sec.startswith(".data.rel.ro."):
        return locations[data[8:]]
    if "average5POW10" in sec:
        assert len(data) == 56
        for i in range(56):
            bad = bytearray(data)
            bad[i] ^= 1
            assert bytes(bad) not in pool
        return pool[data]
    return pool[data[:int(sec.removeprefix(".rodata.cst"))]]


dispatch = dyn[witness(wrapper+4, "mov")][1]
assert witness(dispatch+43, "mov") == witness(wrapper+4, "mov")
for offset in (12, 19, 32):
    target = witness(dispatch+offset, "lea")
    if offset == 12:
        callee(target)
    else:
        op = next(md.disasm(im.get(target, 10), target))
        print(hex(target), op.bytes.hex(), op.mnemonic, op.op_str)
        assert op.mnemonic.startswith("vfmadd") and op.mnemonic.endswith("sd")

compare(Path(__file__).resolve().parent.parent, "b9", 0x4525f90, 0x4526181, resolve)
