# SPDX-License-Identifier: MIT
"""Offline child build and static #115 HIP-3 field placement check."""
import csv
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
sha = lambda data: hashlib.sha256(data).hexdigest()
node = Path("artifacts/node/115/hl-node")
blob = node.read_bytes()
assert sha(blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(blob), "capstone", cs.__version__, "pyelftools", elftools.__version__)
with node.open("rb") as stream:
    elf = ELFFile(stream)
    sections = {name: elf.get_section_by_name(name).header for name in
                (".text", ".rodata", ".eh_frame", ".eh_frame_hdr")}


def read(section, addr, size):
    h = sections[section]
    off = addr - h.sh_addr
    assert 0 <= off <= h.sh_size - size
    pos = h.sh_offset + off
    return blob[pos:pos + size]


with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}


def body(addr):
    row = index[addr]
    hdr = sections[".eh_frame_hdr"].sh_addr
    assert read(".eh_frame_hdr", hdr, 4) == bytes.fromhex("011b033b")
    x, y = struct.unpack("<ii", read(".eh_frame_hdr", hdr + 12 + 8*int(row["unwind_index"]), 8))
    fde = hdr + y
    assert hdr + x == addr and fde == int(row["fde_va"], 16)
    length, back, delta, size = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    cie = fde + 4 - back
    assert length >= 12 and cie == int(row["cie_va"], 16)
    # zPLR CIE with signed PC-relative 4-byte FDE encoding
    assert read(".eh_frame", cie + 8, 17) == bytes.fromhex("017a504c5200017810079b11244b051b1b")
    assert fde + 8 + delta == addr and addr + size == int(row["end_va"], 16)
    return read(".text", addr, size)


def build():
    out = Path("work/build042").resolve()
    flags = "-C save-temps -C symbol-mangling-version=v0 -A warnings"
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    assert "host: x86_64-unknown-linux-gnu" in version and "release: 1.95.0" in version
    print(version.splitlines()[0])
    subprocess.run(["cargo", "+1.95.0", "build", "-j2", "-q", "--offline", "--locked",
                    "--release", "--manifest-path", "src/node115-risk-state-codecs/b/Cargo.toml",
                    "--bin", "recon"], check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS=flags))
    found = {}
    edges = []
    for path in sorted((out / "release/deps").glob("recon-*.rcgu.o")):
        if ".recon." not in path.name and "risk_state_codecs" not in path.name:
            continue
        with path.open("rb") as stream:
            e = ELFFile(stream)
            for rel in e.iter_sections():
                if not rel.name.startswith(".rela.text."):
                    continue
                main = rel.name.endswith("5recon4main")
                if not main and not all(k in rel.name for k in
                                        ("17risk_state_codecs6margin", "14RawMarginTable", "17ContentSerializer")):
                    continue
                code = e.get_section(rel["sh_info"]).data()
                syms = e.get_section(rel["sh_link"])
                fields = []
                for r in rel.iter_relocations():
                    symbol = syms.get_symbol(r["r_info_sym"])
                    name = symbol.name
                    off, kind = r["r_offset"], r["r_info_type"]
                    if main:
                        if name.endswith("17risk_state_codecs12exercise_all"):
                            assert kind == 9 and r["r_addend"] == -4 and code[off-2:off] == b"\xff\x15"
                            edges.append(off)
                        continue
                    assert r["r_addend"] == -4 and kind in (2, 4, 9)
                    if kind == 2:
                        sec = e.get_section(symbol["st_shndx"])
                        pos = symbol["st_value"]
                        name = sec.data()[pos:pos+symbol["st_size"]].decode()
                    fields.append((off, kind, name))
                if not main:
                    fmt, = [s for s in ("serde_json", "rmp_serde") if s in rel.name]
                    assert fmt not in found
                    found[fmt] = code, fields
    edge, = edges
    print(f"recon::main +{edge:#x} GOTPCREL -4 -> risk_state_codecs::exercise_all")
    return found


prior = Path("research/work-items/RE-010-alt-action-serializers")
records = {r["start"]: r for r in json.loads((prior/"comparison.json").read_text())["records"]}
archive = (prior/"bodies.bin").read_bytes()


def compare(addr, orig):
    target = body(addr)
    if isinstance(orig, int):
        r = records[orig]
        pos = r["source_offset"]
        code = archive[pos:pos+len(target)]
        assert sha(code) == r["source_body_sha256"]
        fields = [(f["offset"], f["kind"], "") for f in r["relocations"]]
        assert all(f["width"] == 4 and f["addend"] == -4 for f in r["relocations"])
    else:
        code, fields = orig
        print("object", code.hex())
    assert len(code) == len(target)
    diffs = {i for i, (a, b) in enumerate(zip(target, code)) if a != b}
    mask = {j for off, _, _ in fields for j in range(off, off+4)}
    assert diffs <= mask and len(mask) == 4*len(fields)
    print(f"{addr:#x} FDE={len(code)} raw_diff={len(diffs)} mask={len(mask)} outside=0")
    for off, kind, name in fields:
        dest = addr + off + 4 + struct.unpack_from("<i", target, off)[0]
        if name:
            if kind == 2:
                assert read(".rodata", dest, len(name)) == name.encode()
            elif "RawMarginTier" in name:
                name = "serialize_field<Vec<RawMarginTier>>"
            elif "String" in name:
                name = "serialize_field<String>"
            elif "drop_in_place" in name:
                name = "drop_in_place"
            print(f" +{off:x} type={kind} A=-4 -> {dest:#x} {name}")
    return {o: k for o, k, _ in fields}


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(addr, code):
    ins = list(md.disasm(code, addr))
    assert sum(i.size for i in ins) == len(code)
    return ins


def rip(i):
    assert i.mnemonic == "lea" and i.operands[1].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp


def check_arm(addr, mp, wrapper, init, fields, slot=4):
    ins = decode(addr, body(addr))
    by_va = {i.address: n for n, i in enumerate(ins)}
    jump = next(n for n, i in enumerate(ins) if i.mnemonic == "jmp")
    seq = [i.mnemonic + " " + i.op_str for i in ins[:jump+1]]
    assert seq[-3:] == (["movsxd rcx, dword ptr [rdx + rcx*4]", "add rcx, rdx", "jmp rcx"]
                       if mp else ["movsxd rax, dword ptr [rcx + rax*4]", "add rax, rcx", "jmp rax"])
    assert ("mov r14, rsi" if mp else "mov rbx, rdi") in seq
    assert seq[-5] == ("movzx ecx, byte ptr [rsi]" if mp else "movzx eax, byte ptr [rdi]")
    table = rip(ins[jump-3])
    entry = table + struct.unpack("<i", read(".rodata", table+slot*4, 4))[0]
    arm = ins[by_va[entry]:]
    calls = [i for i in arm if i.mnemonic == "call"][:3]
    arm = arm[:arm.index(calls[-1])+1]
    literals = [rip(i) for i in arm if i.mnemonic == "lea" and i.operands[1].mem.base == cs.x86.X86_REG_RIP]
    expected = [b"Hip3DeployAction", b"insertMarginTable", b"dex", b"marginTable"]
    assert len(literals) == 4 and all(read(".rodata", p, len(s)) == s for p, s in zip(literals, expected)), "arm keys"
    assert [i.operands[0].imm for i in calls] == [init, 0x25c6f50 if mp else 0x25c5400, wrapper]
    assert all(fields[i.address-addr+1] == 4 for i in calls)
    guards = [i for i in arm if i.group(cs.CS_GRP_JUMP)]
    assert [i.mnemonic for i in guards] == (["je", "jne"] if mp else ["jo", "jne"])
    assert all(i.operands[0].imm in by_va and i.operands[0].imm > calls[-1].address for i in guards)
    assert calls[0].address < guards[0].address < calls[1].address < guards[1].address
    base, arg, count = ("r14", "r8", "ecx") if mp else ("rbx", "rcx", "edx")
    ops = [i.mnemonic+" "+i.op_str for i in arm]
    for op in ("mov ecx, 0x10", "mov r8d, 4", "push 2", "push 0x11",
               f"lea {arg}, [{base} + 8]", f"mov {count}, 3", f"add {base}, 0x20",
               f"mov {count}, 0xb", f"mov {arg}, {base}"):
        assert op in ops
    assert ops[-2] == f"mov {arg}, {base}"
    assert ops.index(f"lea {arg}, [{base} + 8]") < arm.index(calls[1]) < ops.index(f"add {base}, 0x20")
    assert ops.index(f"mov {count}, 3") < arm.index(calls[1]) < ops.index(f"mov {count}, 0xb")
    print(f" slot[4] {table:#x}->{entry:#x} keys", *(hex(p) for p in literals),
          "calls", *(f"{i.address:#x}->{i.operands[0].imm:#x}" for i in calls),
          "guards", *(f"{i.mnemonic}->{i.operands[0].imm:#x}" for i in guards))


def nested(leaf, mp, obj):
    ins = decode(leaf, body(leaf))
    ops = [i.mnemonic + " " + i.op_str for i in ins]
    assert "mov r14, rsi" in ops[:8]
    literals = [name for _, kind, name in obj[1] if kind == 2]
    assert literals == ["RawMarginTable", "description", "marginTiers"]
    calls = [(i, op) for i, op in enumerate(ins) if op.mnemonic == "call"][:3]
    first, second = calls[1:]
    assert ops[first[0]-1] == ops[second[0]-1] == ("mov r8, r14" if mp else "mov rcx, r14")
    assert "add r14, 0x18" in ops[first[0]:second[0]]
    fields = {off: name for off, kind, name in obj[1] if kind == 4}
    for (_, call), ty in zip((first, second), ("6String", "13RawMarginTier")):
        sym = fields[call.address - leaf + 1]
        assert "serialize_field" in sym and ty in sym
        dest = call.operands[0].imm
        assert dest in index
    print(" table offsets: description=+0 marginTiers=+24")


def bridge(addr, data, mp, leaf, fields):
    ins = decode(addr, data)
    first = next(i for i in ins if i.mnemonic == "call")
    n = ins.index(first)
    assert ins[n-1].op_str == ("rsi, r8" if mp else "rsi, rcx")
    assert fields[first.address-addr+1] == 4
    assert first.operands[0].imm == leaf, "wrong table serializer"
    assert ins[n+1].mnemonic == "cmp" and ins[n+1].operands[1].imm == 28
    print(f" bridge {first.address:#x}->{leaf:#x} rel32={first.bytes[1:].hex()} {ins[n-1].op_str}")


compiled = build()
for mp, fmt, leaf, wrapper, peers in [
    (False, "serde_json", 0x28983a0, 0x25c8880, [(0x28c25c0, 0x2611df0), (0x28c34d0, 0x2612340)]),
    (True, "rmp_serde", 0x2898900, 0x25c7f40, [(0x28c43e0, 0x26125a0), (0x28c5160, 0x2612010)]),
]:
    print(fmt)
    compare(leaf, compiled[fmt])
    nested(leaf, mp, compiled[fmt])
    fields = compare(wrapper, wrapper)
    bridge(wrapper, body(wrapper), mp, leaf, fields)
    bad = bytearray(body(wrapper))
    bad[min(fields)] ^= 1
    try:
        bridge(wrapper, bad, mp, leaf, fields)
    except AssertionError as error:
        assert str(error) == "wrong table serializer"
        print("rejected corrupt bridge displacement inside relocation mask")
    else:
        raise AssertionError("corruption accepted")
    for addr, init in peers:
        outer = compare(addr, peers[0][0])
        check_arm(addr, mp, wrapper, init, outer)
