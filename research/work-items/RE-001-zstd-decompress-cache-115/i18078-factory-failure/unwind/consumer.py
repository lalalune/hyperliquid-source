"""RE-001 #18078. Consumer exception dispatch for the null-holder paths."""
from io import BytesIO
from contextlib import redirect_stdout
from check import elf, read, body, decoder, unpack_from
from edges import walk, landing

start = 0x616c010
fde = body(start, 0x616d021, ((0x616c15d, 0x616c1cb), (0x616cd10, 0x616cd40)))
body(0x616beac, 0x616c001, ((0x616bee0, 0x616beff), (0x616bf69, 0x616bf99)))
assert read(fde+16, 1) == b'\x04'
addr = fde+17+unpack_from("<i", read(fde+17, 4))[0]
assert addr == 0x427802

# Resolve PLT branch destinations through the actual jump slot relocations.
rel = elf.get_section_by_name(".rela.plt")
symbols = elf.get_section(rel["sh_link"])
for pc, name in [(0x63f0e30, "_Znam"), (0x63f0a50, "_Unwind_Resume"),
                 (0x63f0db0, "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_disposeEv")]:
    raw = read(pc, 6)
    assert raw[:2] == b'\xff\x25'
    slot = pc+6+unpack_from("<i", raw, 2)[0]
    row, = (r for r in rel.iter_relocations() if r["r_offset"] == slot)
    assert row["r_info_type"] == 7 and symbols.get_symbol(row["r_info_sym"]).name == name
    print(f"PLT {pc:x} {raw.hex()} slot {slot:x} JUMP_SLOT {name}")


def check(get):
    raw = get(addr, 164)
    assert raw[:5] == bytes.fromhex("ffff019f01")  # 0x1f + (1 << 7)
    print(f"LSDA {addr:x}", raw.hex())
    stream = BytesIO(raw[5:])

    def uleb():
        n = 0
        for shift in range(0, 35, 7):
            b = stream.read(1)
            assert b
            n |= (b[0] & 127) << shift
            if b[0] < 128:
                return n
        raise ValueError("oversize")

    rows = []
    while stream.tell() < 159:
        lo, size, pad, action = start+uleb(), uleb(), uleb(), uleb()
        assert not action and size and (not rows or rows[-1][1] <= lo)
        hi = lo+size
        pad = start+pad if pad else 0
        assert hi <= 0x616d021 and pad < 0x616d021
        rows.append((lo, hi, pad))
        print(f"[{lo:x},{hi:x}) -> {pad:x}")
    assert len(rows) == 28
    for pc, target, expected in (
        (0x616c137, "0x61bd4f0", 0), (0x616c17a, "qword ptr [rax + 0x98]", 0),
        (0x616cd21, "0x63f0e30", 0), (0x616c1c6, "0x628dee0", 0x616cffd),
        (0x616c34c, "0x5d8b3c0", None), (0x616c39b, "0x61cf670", 0x616cfc1)
    ):
        op = next(decoder.disasm(get(pc, 15), pc, 1))
        assert op.mnemonic == "call" and op.op_str == target
        assert all(landing(rows, ip) == expected for ip in range(pc, pc+op.size))
        print(f"{pc:x} {op.bytes.hex()} call {target} pad",
              "absent" if expected is None else hex(expected))
    assert landing(rows, 0x616c180) is None and landing(rows, 0x616c1cb) is None
    resume = [0x63f0a50]
    assert walk(get, landing(rows, 0x616c39f), {0x616bef5: False}) == [0x63f0db0]+resume
    for empty in (True, False):
        assert walk(get, landing(rows, 0x616c1ca), {
            0x616bf71: empty, 0x616bf8f: False
        }) == ([] if empty else [0x6167cb4])+resume


check(read)
for at in (0x427805, 0x427808, 0x42780e, 0x616c17c, 0x616cd22, 0x616bee4, 0x616bf7e):
    def mutate(pc, size):
        data = bytearray(read(pc, size))
        if pc <= at < pc+size:
            data[at-pc] ^= 1
        return bytes(data)
    try:
        with redirect_stdout(None):
            check(mutate)
    except AssertionError:
        print(f"rejected bit 0 at {at:x}")
    else:
        raise RuntimeError(hex(at))
