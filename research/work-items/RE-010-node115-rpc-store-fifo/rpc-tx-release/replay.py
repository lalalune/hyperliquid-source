"""RE-011 #3922 static Rust and LSDA comparison, repo root."""
import hashlib
import io
from pathlib import Path
import runpy
import struct

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")
pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == pin
print("RE-011 #3922 node115", pin, "capstone", capstone.__version__)
support = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
image = support["Image"](data)
get, slots = image.get, image.relocs()
_, records = support["eh_frame_records"](data, image.sections)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def body(va, end):
    record, = [r for r in records if r["start"] == va]
    assert record["end"] == end
    code = get(va, end-va)
    print("FDE", hex(va), hex(end), code.hex())
    return record, code


def relative(addr, expected):
    assert slots[addr][:2] == (8, expected)
    print("RELATIVE", hex(addr), hex(expected))


def sites(record, buf):
    assert buf[:5] == bytes.fromhex("ff9b250121")
    table = io.BytesIO(buf[5:38])
    rows = []
    while table.tell() < 33:
        fields = []
        for _ in range(4):
            value = shift = 0
            while True:
                byte, = table.read(1)
                value |= (byte & 127) << shift
                if byte < 128:
                    break
                shift += 7
            fields.append(value)
        start, length, pad, action = fields
        va = record["start"]
        rows.append((va+start, va+start+length, va+pad if pad else 0, action))
    return rows


def caller(va, end, expected):
    r, code = body(va, end)
    f = r["fde"]
    cie, fde = get(r["cie"], 32), get(f, 84)
    assert cie[9:15] == b"zPLR\0\x01" and cie[23:25] == b"\x1b\x1b"
    assert fde[0] == 80 and fde[16] == 4
    lsda = f+17+struct.unpack_from("<i", fde, 17)[0]
    buf = get(lsda, 44)
    print("CIE FDE LSDA", hex(r["cie"]), cie.hex(), hex(f), fde.hex(), hex(lsda), buf.hex())
    rows = sites(r, buf)
    assert rows == expected
    assert sites(r, buf[:7]+bytes([buf[7]^1])+buf[8:]) != expected
    ins = {i.address: i for i in cs.disasm(code, va)}
    assert sum(i.size for i in ins.values()) == len(code)
    for lo, hi, pad, action in rows:
        assert lo in ins and (hi in ins or hi == end) and (not pad or pad in ins)
        print("site", hex(lo), hex(hi), hex(pad), action)
    for pc, i in ins.items():
        if i.mnemonic == "call":
            row = next((x for x in rows if x[0] <= pc < x[1]), None)
            print(hex(pc), i.op_str, "pad", hex(row[2]) if row else "outside table")
    return ins


def functions(build):
    result = {}
    for path in sorted(Path(build).glob("b-*.l-*.rcgu.o.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and isinstance(sym["st_shndx"], int):
                sec = obj.get_section(sym["st_shndx"])
                if sym["st_value"] == 0 and sym["st_size"] == sec.data_size:
                    rel = obj.get_section_by_name(".rela"+sec.name)
                    edges = []
                    if rel:
                        tab = obj.get_section(rel["sh_link"])
                        for x in rel.iter_relocations():
                            dest = tab.get_symbol(x["r_info_sym"])
                            name = dest.name or obj.get_section(dest["st_shndx"]).name
                            edges.append((x["r_offset"], x["r_info_type"], name, x["r_addend"]))
                    assert sym.name not in result
                    result[sym.name] = sec.data(), edges
    return result


def compare(fn, va, end, expected):
    raw, edges = fn
    _, target = body(va, end)
    print("object", raw.hex(), edges)
    assert len(raw) == len(target)
    assert edges == [e[:4] for e in expected]
    out = bytearray(raw)
    for off, kind, name, add, dest in expected:
        assert kind in (2, 4, 9) and add == -4 and raw[off:off+4] == bytes(4)
        struct.pack_into("<i", out, off, dest+add-va-off)
    print("placed", out.hex(), "raw equal", sum(x == y for x, y in zip(raw, target)))
    assert out == target and raw != target
    for off in [0]+[e[0] for e in edges]:
        bad = out.copy()
        bad[off] ^= 1
        assert bad != target
    print("placed equal", len(out), "code, placement and LSDA controls passed")


if __name__ == "__main__":
    ins = caller(0x57e69b0, 0x57e6d3e, [
        (0x57e69e6, 0x57e69f6, 0x57e6cfd, 0),
        (0x57e69f6, 0x57e6ce2, 0, 0),
        (0x57e6ce2, 0x57e6cfb, 0x57e6d1d, 0),
        (0x57e6d07, 0x57e6d15, 0x57e6d17, 1),
        (0x57e6d27, 0x57e6d30, 0x57e6d38, 1),
        (0x57e6d30, 0x57e6d3e, 0, 0)])
    for pc in [0x57e6ace, 0x57e6aed, 0x57e6c2b, 0x57e6d0f, 0x57e6d2a]:
        i = ins[pc]
        assert pc+i.size+struct.unpack("<i", i.bytes[-4:])[0] == 0x64e4cb8
    for pc in [0x57e6b77, 0x57e6cb3]:
        assert ins[pc].op_str == "rbp"
    relative(0x64e4cb8, 0x5a8e7c0)
    relative(0x64df4a0, 0x635de30)
    relative(0x64df4c0, 0x1680cab)
    funcs = functions("work/i3922/tx/target/release/deps")
    owner, = [n for n in funcs if "8owned_tx" in n]
    links = [e for e in funcs[owner][1] if "drop_slow" in e[2]]
    print(owner, len(funcs[owner][0]), links)
    slow, = {e[2] for e in links}
    assert len(links) == 3 and "5alloc4sync16Arc" in slow
    compare(funcs[slow], 0x5a8e7c0, 0x5a8e7f9,
            [(off, 9, "_rjem_sdallocx", -4, 0x64df4a0) for off in [21, 51]])
