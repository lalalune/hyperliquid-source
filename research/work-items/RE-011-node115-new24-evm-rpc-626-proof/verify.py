"""Offline RE-011 caller and string serialization differential. Run from repo root."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory
import json

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")
P = Path(__file__).parent
S = Path("src/reth-rpc-server-types")
W = P.parent / "RE-002-i3929-zforks-byte-matches-wave5"
BASE = "00efe93c37332eb1bddaae5e4ee298a6e3a2415a"
node = Path("artifacts/node/115/hl-node")
digest = sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
with node.open("rb") as f:
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64"
    text = elf.get_section_by_name(".text")
    eh = elf.get_section_by_name(".eh_frame")
    ro = elf.get_section_by_name(".rodata")
    slots = {addr: dest for addr, info, dest in
             iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if info == 8}
    code, frames, data = text.data(), eh.data(), ro.data()

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {}


def body(fde, start, size, expected):
    # Both observed CIEs encode initial_location as pcrel sdata4.
    off = fde - eh["sh_addr"]
    length, back, delta, span = unpack_from("<IIiI", frames, off)
    cie = off + 4 - back
    assert frames[cie+4:cie+8] == bytes(4)
    if frames[cie+8:cie+12] == b"\x01zR\0":
        assert frames[cie+15:cie+17] == b"\x01\x1b"
    else:
        assert frames[cie+8:cie+14] == b"\x01zPLR\0"
        assert frames[cie+17:cie+19] == b"\x07\x9b" and frames[cie+24] == 0x1b
    assert length >= 12 and (fde + 8 + delta, span) == (start, size)
    pos = start - text["sh_addr"]
    raw = code[pos:pos+span]
    assert sha256(raw).hexdigest() == expected
    block = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in block.values()) == span
    jumps = [i for i in block.values() if i.group(CS_GRP_JUMP)]
    assert all(i.operands[0].type == X86_OP_IMM and i.operands[0].imm in block for i in jumps)
    ins.update(block)
    print(f"FDE {fde:x} {start:x}+{span} insns={len(block)} jumps={len(jumps)}", expected)
    return raw


rpc = body(0x13c88a4, 0x5bda990, 301, "0b1131a25f36e614371928cd8ecf32635a6fe911addf4b6fbca3a596277dcab7")
body(0x13c8810, 0x5bda010, 331, "80349f65891d9f7ada33bc6d7f736c0f4b1e4256b31b044a07aa65b59ebfc844")
body(0xfd95ec, 0x5bdad70, 624, "a057eaec0ca63e01e77e524471a805f61c4fd3dcf7a629dc5dcacad14e9f0a76")
row = next(r for r in json.loads((W / "records.json").read_text())["records"] if r["key"] == "rpc_err")
obj = (W / "bodies.bin").read_bytes()[737:1038]
assert sha256(obj).hexdigest() == row["source_body_sha256"] == "2ca9104ba474653db7e41602e9bf7b33e60fb0e56b4c7ddf8f32a0e0e147a689"
diff = {i for i, (a, b) in enumerate(zip(obj, rpc)) if a != b}
fields = set()
for r in row["relocations"]:
    assert r["width"] == 4 and r["addend"] == -4 and r["kind"] in (2, 4, 9)
    pos = r["offset"]
    kind = {2: "PC32", 4: "PLT32", 9: "GOTPCREL"}[r["kind"]]
    dest = 0x5bda990 + pos + 4 + unpack_from("<i", rpc, pos)[0]
    print(f"wave5 +{pos} {kind} -4 -> {dest:x}" + (f" RELATIVE {slots[dest]:x}" if dest in slots else ""))
    fields.update(range(r["offset"], r["offset"] + 4))
assert len(fields) == 56 and len(diff) == 40 and diff <= fields
print("wave5 object", sha256(obj).hexdigest(), "raw differences", sorted(diff))
for addr, dest in [(0x5bda9c0, 0x5bdb900), (0x5bda9cf, 0x5bda010),
                   (0x5bdaa0f, 0x5bdbdd0), (0x5bda06b, 0x5bdad70)]:
    i = ins[addr]
    assert i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM and i.operands[0].imm == dest

for addr in sorted(ins):
    if any(lo <= addr <= hi for lo, hi in [
        (0x5bda9b0, 0x5bda9cf), (0x5bdaa0f, 0x5bdaa0f), (0x5bda026, 0x5bda026),
        (0x5bda065, 0x5bda06b), (0x5bdad9d, 0x5bdadb0), (0x5bdadce, 0x5bdade0),
        (0x5bdae2e, 0x5bdae40), (0x5bdae55, 0x5bdae67), (0x5bdae80, 0x5bdae8a),
        (0x5bdaf5c, 0x5bdaf5c)]):
        i = ins[addr]
        print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def table(addr, slot, dest, size):
    i = ins[addr]
    op = i.operands[1]
    assert op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
    assert addr + i.size + op.mem.disp == slot and slots[slot] == dest
    pos = dest - ro["sh_addr"]
    raw = data[pos:pos+size]
    print(f"RELATIVE {slot:x} -> {dest:x}", raw.hex())
    return raw


esc = table(0x5bdada9, 0x64e13d8, 0x946dcc, 256)
digits = table(0x5bdadb0, 0x64e13e0, 0x946ecc, 16)


def quote(s, lookup):
    out = bytearray(b'"')
    for b in s:
        tag = lookup[b]
        if not tag:
            out.append(b)
        elif tag == 0x75:
            out.extend(b"\\u00")
            out.extend((digits[b >> 4], digits[b & 15]))
        else:
            out.extend((92, tag))
    return bytes(out) + b'"'


def run(exe, cases):
    payload = "".join(mode + s.hex() + "\n" for mode, s in cases).encode()
    lines = check_output([exe], input=payload).split(b"\n")
    assert lines.pop() == b"" and len(lines) == len(cases)
    return lines


def build(tmp, src, name):
    lib = tmp / ("lib" + name + ".rlib")
    flags = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes"]
    check_output(flags + ["--crate-type=rlib", "--crate-name=reth_rpc_server_types", src, "-o", lib])
    check_output(flags + [P / "check.rs", "--extern", f"reth_rpc_server_types={lib}", "-o", tmp / name])
    return tmp / name


with TemporaryDirectory(dir="work") as scratch:
    tmp = Path(scratch)
    old = check_output(["git", "show", BASE + ":" + str(S / "src/result.rs")])
    assert sha256(old).hexdigest() == "6a6ea6fab689acd64794735ecd4c524d6861e721179a371a2048a0b9d55313d0"
    (tmp / "old.rs").write_bytes(old)
    single = [("s", bytes([i])) for i in range(128)]
    before = run(build(tmp, tmp / "old.rs", "before"), single)
    mismatch = [i for i, (_, s) in enumerate(single) if before[i] != quote(s, esc)]
    assert mismatch == [8, 12]
    for i in mismatch:
        print(f"base {i:02x}", before[i], "target", quote(bytes([i]), esc))
    cases = single + [("s", bytes([i, j])) for i in range(128) for j in range(128)]
    cases += [("s", s) for s in [b"", "é\b𝄞\f中".encode(), bytes(range(128))]]
    cases += [("s", b"x" * n + b"\x08\x0c") for n in (121, 122, 123)]
    cases += [("r", bytes(range(n))) for n in (0, 1, 61, 62, 63, 256)]
    actual = run(build(tmp, S / "src/lib.rs", "after"), cases)

    def differences(lookup):
        return [i for i, ((mode, s), value) in enumerate(zip(cases, actual))
                if value != quote(s if mode == "s" else b"0x" + s.hex().encode(), lookup)]

    assert not differences(esc)
    print("matched", len(cases), "including raw output lengths 127/128/129 and rpc None separately")
    corrupt = bytearray(esc)
    corrupt[8] = ord("u")
    rejected = differences(corrupt)
    assert rejected == [i for i, (mode, s) in enumerate(cases) if mode == "s" and 8 in s]
    assert rejected and rejected[0] == 8
    print("corrupt ESCAPE[8]=u rejected", len(rejected), "cases")
