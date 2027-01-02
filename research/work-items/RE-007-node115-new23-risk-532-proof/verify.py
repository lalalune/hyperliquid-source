"""Offline #115 deficit scan exception edges. Run from the repository root."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess

import capstone
import elftools
from elftools.elf.elffile import ELFFile

assert __debug__, "requires assertions"
node = Path("artifacts/node/115/hl-node")
blob = node.read_bytes()
digest = hashlib.sha256(blob).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(node.open("rb"))
section = elf.get_section_by_name
text = section(".text")
hdr = section(".eh_frame_hdr")
gcc = section(".gcc_except_table")
for sec in (hdr, gcc, section(".eh_frame")):
    assert sec["sh_offset"] == sec["sh_addr"]
base = hdr["sh_addr"]
assert blob[base:base+4] == bytes.fromhex("011b033b")
frames = {base+a: base+b for a, b in struct.iter_unpack("<ii", hdr.data()[12:])}
relative = {a: v for a, t, v in struct.iter_unpack("<QQq", section(".rela.dyn").data()) if t == 8}
personality, = [a for a, v in relative.items() if v == 0x5cad7b0]
print("rust_eh_personality", hex(personality), "RELATIVE", hex(relative[personality]))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def rec(buf, offset):
    length, = struct.unpack_from("<I", buf, offset)
    return buf[offset:offset+4+length]


def frame(pc):
    pos = frames[pc]
    cie, delta, size = struct.unpack_from("<IiI", blob, pos+4)
    assert pos+8+delta == pc
    return pos, pos+4-cie, size


def code(pc):
    size = frame(pc)[2]
    off = text["sh_offset"] + pc - text["sh_addr"]
    return blob[off:off+size]


def decode(raw, pc):
    ins = {i.address: i for i in md.disasm(raw, pc)}
    assert sum(i.size for i in ins.values()) == len(raw)
    for i in ins.values():
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].imm in ins
    return ins


def rows(table):
    assert table[:2] == b"\xff\x9b" and table[3] == 1
    pos = 5
    end = pos + table[4]

    def uleb():
        nonlocal pos
        n = shift = 0
        while pos < end:
            c = table[pos]
            pos += 1
            n |= (c & 127) << shift
            if c < 128:
                return n
            shift += 7
        raise ValueError("truncated LSDA")

    result = []
    while pos < end:
        start, length, pad, action = [uleb() for _ in range(4)]
        result.append((start, start+length, pad, action))
    assert table[end:] == bytes.fromhex("7f00000000000000")
    return result


def check_edges(table, ins, pc):
    sites = rows(table)
    for start, stop, pad, action in sites:
        assert pc+start in ins and (pc+stop in ins or stop == frame(pc)[2])
        assert not pad or pc+pad in ins
    for addr, expected in [(0x3914520, (0x391465b, 0)), (0x391456e, (0x391462c, 0)),
                           (0x391464e, (0x3914655, 1)), (0x3914666, (0, 0))]:
        call = ins[addr]
        assert call.mnemonic == "call"
        ip = addr + call.size - 1 - pc
        match = [(pc+p if p else 0, a) for lo, hi, p, a in sites if lo <= ip < hi]
        assert match == [expected], (addr, match)
    return sites


def compare_frame(obj, sym, pc, peer, ins):
    name = obj.get_section(sym["st_shndx"]).name
    eh = obj.get_section_by_name(".eh_frame").data()
    symbols = obj.get_section_by_name(".symtab")
    rels = {}
    for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations():
        s = symbols.get_symbol(r["r_info_sym"])
        rels[r["r_offset"]] = (s.name or obj.get_section(s["st_shndx"]).name,
                               r["r_info_type"], r["r_addend"])
    loc, = [k for k, v in rels.items() if v == (name, 2, 0)]
    at = loc-8
    c = at+4-struct.unpack_from("<I", eh, at+4)[0]
    cie, fde = rec(eh, c), rec(eh, at)
    dest, target_cie, size = frame(pc)
    peer_cie = frame(peer)[1]
    assert target_cie == peer_cie
    print("peer", hex(peer), "CIE", hex(peer_cie), cie.hex(), "FDE", hex(dest), fde.hex())
    print("FDE+8 PC32 .text+0")
    predicted_cie = bytearray(cie)
    # GNU EH records use 4-byte alignment here. LLVM may pad the last record to 8.
    used = len(fde.rstrip(b"\0"))
    aligned = (used+3) & ~3
    assert len(fde)-aligned in (0, 4)
    predicted = bytearray(fde[:aligned])
    struct.pack_into("<IIi", predicted, 0, aligned-4, dest+4-peer_cie, pc-dest-8)
    if pc == 0x3914420:
        assert rels[c+19] == ("DW.ref.rust_eh_personality", 2, 0)
        assert rels[at+17] == (".gcc_except_table."+sym.name, 2, 0)
        ptr, = obj.get_section_by_name(".rela.data.DW.ref.rust_eh_personality").iter_relocations()
        assert symbols.get_symbol(ptr["r_info_sym"]).name == "rust_eh_personality"
        assert (ptr["r_info_type"], ptr["r_offset"], ptr["r_addend"]) == (1, 0, 0)
        struct.pack_into("<i", predicted_cie, 19, personality-peer_cie-19)
        table = obj.get_section_by_name(rels[at+17][0]).data()
        assert gcc.data().count(table) == 1
        lsda = gcc["sh_addr"] + gcc.data().index(table)
        struct.pack_into("<i", predicted, 17, lsda-dest-17)
        print("CIE+19 PC32 DW.ref -> R_X86_64_64 rust_eh_personality; FDE+17 PC32 LSDA",
              hex(lsda), table.hex(), "unique", len(table))
        print("LSDA [start,end) pad action", check_edges(table, ins, pc))
        bad = bytearray(table)
        bad[8:10] = table[14:16]  # redirect first cleanup to the second, still valid code
        assert rows(bad)[0][2] == rows(table)[1][2]
        try:
            check_edges(bad, ins, pc)
        except AssertionError:
            print("rejected margin -> growth landing pad")
        else:
            raise AssertionError("accepted corrupt LSDA")
    else:
        assert fde[16] == 0 and at+17 not in rels
    for label, raw, placed, addr in [("CIE", cie, predicted_cie, peer_cie),
                                      ("FDE", fde, predicted, dest)]:
        actual = rec(blob, addr)
        print(label, "raw differing offsets", [i for i,(x,y) in enumerate(zip(raw, actual)) if x != y],
              "extra raw bytes", len(raw)-len(actual), "placed", placed.hex())
        assert placed == actual


def compare(obj, sym, pc, peer):
    sec = obj.get_section(sym["st_shndx"])
    raw = sec.data()
    native = code(pc)
    assert len(native) == len(raw) == sym["st_size"]
    ins = decode(native, pc)
    print(hex(pc), sym.name, raw.hex())
    fields = set()
    symbols = obj.get_section_by_name(".symtab")
    for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
        s = symbols.get_symbol(r["r_info_sym"])
        name = s.name or obj.get_section(s["st_shndx"]).name
        off = r["r_offset"]
        assert r["r_info_type"] in (2, 4, 9) and r["r_addend"] == -4
        fields.update(range(off, off+4))
        addr = pc+off+4+struct.unpack_from("<i", native, off)[0]
        print("rel", hex(off), r["r_info_type"], name, "-4 ->", hex(addr),
              hex(relative[addr]) if addr in relative else "-")
        if pc == 0x3ebf2d0 and "9fold_with" in name:
            assert addr == 0x3914420 and ins[0x3ebf349].operands[0].imm == addr
    diff = {i for i,(x,y) in enumerate(zip(raw, native)) if x != y}
    print("text differences", len(diff), "of", len(raw), "relocation bytes", len(fields))
    assert diff <= fields and len(diff) == (31 if pc == 0x3914420 else 36)
    if pc == 0x3914420:
        calls = []
        for i in ins.values():
            if i.mnemonic == "call":
                op = i.operands[0]
                calls.append(op.imm if op.type == capstone.CS_OP_IMM else
                             relative[i.address+i.size+op.mem.disp])
            if i.mnemonic == "call" or i.address >= 0x391462c:
                print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
        assert calls == [0x3beb390, 0x43bc3d0, 0x635de30, 0x635de30,
                         0x36d2c20, 0x1680cab, 0x38eeba0, 0x63f0a50]
        assert frame(calls[0])[2] == 880
        assert ins[0x3914632].operands[0].imm == 0x3914649
        assert ins[0x3914653].operands[0].imm == 0x391466b
    compare_frame(obj, sym, pc, peer, ins)


build = Path("work/build532").resolve()
env = dict(os.environ, CARGO_TARGET_DIR=str(build),
           RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0")
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for task in ("build", "test"):
    cmd = ["cargo", "+1.95.0", task, "-j2", "--locked", "--offline", "--release",
           "--manifest-path", "src/node115-risk-deficit-scan/Cargo.toml"]
    if task == "test":
        cmd.extend(["--test", "scan"])
    log = subprocess.check_output(cmd, env=env, text=True)
    if task == "test":
        assert "1 passed; 0 failed" in log
        print(next(x for x in log.splitlines() if x.startswith("test scan_keeps_only")))
exe, = [x for x in sorted((build/"release/deps").glob("recon-*")) if x.samefile(build/"release/recon")]
seen = []
for path in sorted(exe.parent.glob(exe.name+".recon.*.rcgu.o")):
    with path.open("rb") as stream:
        obj = ELFFile(stream)
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            for pc, peer, tag in [(0x3914420, 0x3914de0, "9fold_with"),
                                  (0x3ebf2d0, 0x3ebe180, "6helper")]:
                if tag in sym.name and sym["st_size"] == frame(pc)[2]:
                    compare(obj, sym, pc, peer)
                    seen.append(pc)
assert sorted(seen) == [0x3914420, 0x3ebf2d0]
print("PASS")
