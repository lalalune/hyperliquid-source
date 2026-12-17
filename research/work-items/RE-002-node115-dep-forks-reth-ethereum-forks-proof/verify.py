"""Offline RE-002 caller replay. Run from the checkout root."""
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
P = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = [0x5bcc6c0, 0x5bcce70, 0x5bcc9f0, 0x5bccb10, 0x5bccd50,
         0x5bcc7b0, 0x5bccc30, 0x5bcc8d0]
SLOT = [0x64ec1f8, 0x64ec220, 0x64ec218, 0x64ec228, 0x64ec208,
        0x64ec200, 0x64ec210, 0x64ea6f8]
INSERT = 0x5bd51a0
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def insns(data, start):
    code = list(md.disasm(data, start))
    assert sum(i.size for i in code) == len(data)
    return code


def target(i):
    op = i.operands[-1]
    if op.type == capstone.CS_OP_IMM:
        return op.imm
    assert op.mem.base == capstone.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


def check_node(elf):
    def read(a, n):
        off, = elf.address_offsets(a, n)
        elf.stream.seek(off)
        return elf.stream.read(n)

    hdr = elf.get_section_by_name(".eh_frame_hdr")
    h = hdr.data()
    base = hdr["sh_addr"]
    assert h[:4] == bytes.fromhex("011b033b")
    assert struct.unpack_from("<I", h, 8)[0] * 8 + 12 == len(h)
    frames = {base+x: base+y for x, y in struct.iter_unpack("<ii", h[12:])}

    def body(a):
        f = frames[a]
        _, back, disp, size = struct.unpack("<IIiI", read(f, 16))
        cie = f + 4 - back
        assert cie == 0x103d604 and read(cie+23, 2) == b"\x1b\x1b"
        assert f + 8 + disp == a
        return read(a, size)

    dyn = elf.get_section_by_name(".dynsym")
    rel = {}
    for section in (".rela.dyn", ".rela.plt"):
        for a, info, val in struct.iter_unpack("<QQq", elf.get_section_by_name(section).data()):
            if info == 8:
                rel[a] = val
            elif info & 0xffffffff in (6, 7):
                rel[a] = dyn.get_symbol(info >> 32).name
    assert [rel[s] for s in SLOT] == START
    assert rel[0x64df508] == "memcpy" and rel[0x64df4c0] == 0x1680cab
    assert rel[target(insns(read(0x63f0a50, 6), 0x63f0a50)[0])] == "_Unwind_Resume"
    assert rel[0x64ea700] == 0x5bccf90
    path = b"z_forks/reth-ethereum-forks/src/hardforks/mod.rs"
    assert rel[0x64be9b0] == 0x44eb36 and read(0x44eb36, 48) == path
    assert struct.unpack("<QII", read(0x64be9b8, 16)) == (48, 150, 20)
    prior = P.parent / "RE-002-i3929-zforks-byte-matches-wave6"
    row = json.loads((prior / "records.json").read_text())["records"][1]
    old = (prior / "bodies.bin").read_bytes()[row["offset"]:]
    native = body(INSERT)
    assert sha(old) == row["body_sha256"] and sha(native) == row["target_body_sha256"]
    allowed = {r["offset"]+k for r in row["relocations"] for k in range(r["width"])}
    assert len(old) == len(native) == 1224 and len(allowed) == 72
    assert all(i in allowed or u == v for i, (u, v) in enumerate(zip(old, native)))
    at = {i.address: i for i in insns(native, INSERT)}
    assert [target(at[a]) for a in (0x5bd51d5, 0x5bd51e0, 0x5bd5638)] == [
        0x940c50, 0x64be9c8, 0x64be9b0]
    print("wave6 archive insert 5bd51a0 FDE 1224 literal 1152 Location 44eb36:150:20")
    names = []
    for j in range(17):
        length, = struct.unpack("<Q", read(0x940c50+8*j, 8))
        names.append(read(rel[0x64be9c8+8*j], length).decode())
    root = {i.address: i for i in insns(body(0x4345010), 0x4345010)}
    assert [target(root[a]) for a in (0x4345366, 0x43453a2, 0x43453d0)] == [
        SLOT[-1], INSERT, 0x64ea700]
    assert [root[a].operands[-1].imm for a in (0x434537a, 0x4345386, 0x434539d)] == [0, 4, 16]
    print("4345366 -> 64ea6f8 -> pair7; 43453a2", names[16], "tag4(0); 43453d0 -> 5bccf90")
    return body, names


def binding(symbol, j):
    if "6insert17h" in symbol:
        return 4, INSERT
    if "7dispose17h" in symbol:
        return 4, 0x5bce630
    if "panic_in_cleanup" in symbol:
        return 9, 0x64df4c0
    if symbol == "memcpy":
        return 9, 0x64df508
    if symbol == "_Unwind_Resume":
        return 4, 0x63f0a50
    assert j and symbol == f"prev{j-1}"
    return 9, SLOT[j-1]


def compare(raw, node, start, fields):
    assert len(raw) == len(node)
    mask = set()
    for off, kind, dest in fields:
        assert raw[off:off+4] == bytes(4)
        actual = start + off + 4 + struct.unpack_from("<i", node, off)[0]
        assert actual == dest, "destination"
        mask.update(range(off, off+4))
    assert len(mask) == 40
    diffs = [k for k, (u, v) in enumerate(zip(raw, node)) if u != v]
    assert set(diffs) <= mask, "literal"
    return len(diffs)


def replay(obj, body, names):
    archive = bytearray()
    for j, start in enumerate(START):
        section = f".text.pair{j}"
        raw = obj.get_section_by_name(section).data()
        node = body(start)
        rels = obj.get_section_by_name(".rela"+section)
        syms = obj.get_section(rels["sh_link"])
        fields = []
        code = insns(node, start)
        ends = {i.address+i.size: i for i in code}
        for r in rels.iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            name = sym.name or obj.get_section(sym["st_shndx"]).name
            kind, dest = binding(name, j)
            assert r["r_info_type"] == kind and r["r_addend"] == -4
            off = r["r_offset"]
            i = ends[start+off+4]
            assert i.mnemonic in ("call", "mov") and target(i) == dest
            assert (i.imm_offset if kind == 4 else i.disp_offset) == i.size-4
            fields.append((off, kind, dest))
        diff = compare(raw, node, start, fields)
        calls = []
        for k, i in enumerate(code):
            if i.group(capstone.CS_GRP_JUMP):
                assert target(i) in {x.address for x in code}
            if i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_IMM and target(i) == INSERT:
                arg = code[k-1]
                assert arg.op_str.startswith("esi, ")
                key = 0 if arg.mnemonic == "xor" else arg.operands[1].imm
                calls.append(f"{i.address:x}={names[key]}")
        assert len(calls) == 2
        print(f"pair{j} {start:x} archive+{len(archive)} size={len(raw)} raw_diff={diff}",
              f"literal_equal={len(raw)-40}", *calls)
        print(" raw_sha256", sha(raw), "target_sha256", sha(node))
        print(" offset:kind:destination", " ".join(f"{o}:{t}:{d:x}" for o,t,d in fields))
        archive.extend(raw)
        if j == 7:
            for addr, reason in [(0x5bcc947, "literal"), (0x5bcc919, "destination")]:
                bad = bytearray(node)
                bad[addr-start] ^= 1
                try:
                    compare(raw, bad, start, fields)
                except AssertionError as e:
                    assert str(e) == reason
                    print(f"control {addr:x} xor 1 rejected: {reason}")
                else:
                    raise AssertionError("corruption accepted")
    return archive


def main():
    assert sha(NODE.read_bytes()) == SHA
    print("RE-002 #3929 Linux x86-64 #115", SHA)
    print("python", sys.version.split()[0], "capstone", capstone.__version__, "elftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as tmp, NODE.open("rb") as f:
        body, names = check_node(ELFFile(f))
        out = Path(tmp).resolve() / "chain.o"
        flags = "rustc +1.95.0 --edition=2024 --crate-type=lib -Ccodegen-units=1 -Copt-level=3 -Coverflow-checks=yes --emit=obj chain.rs -o".split()
        print(*flags, "<work-temp>/chain.o")
        subprocess.run([*flags, out], cwd=P, check=True)
        with out.open("rb") as stream:
            archive = replay(ELFFile(stream), body, names)
        assert len(archive) == 2171
        saved = P / "compiler.hex"
        if sys.argv[1:] == ["--record"]:
            saved.write_text(archive.hex()+"\n")
        assert bytes.fromhex(saved.read_text()) == archive
        print("8 FDEs 2171 bytes 1851 literal equal 80 checked fields sha256", sha(archive))


if __name__ == "__main__":
    main()
