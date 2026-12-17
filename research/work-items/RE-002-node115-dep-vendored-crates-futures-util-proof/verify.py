"""Static #115 replay. Run from checkout root with ordinary Python assertions."""
import csv
import hashlib
import io
import json
import re
import struct
import sys
import tarfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
sha = lambda x: hashlib.sha256(x).hexdigest()
here = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(node), "capstone", capstone.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(node))
obj = ELFFile(io.BytesIO(Path(sys.argv[1]).read_bytes()))
print("object", sha(Path(sys.argv[1]).read_bytes()))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(va, n, section=".text"):
    s = elf.get_section_by_name(section)
    off = va - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - n
    i = s["sh_offset"] + off
    return node[i:i+n]


def rip(ins):
    mem = ins.operands[-1].mem
    assert mem.base == capstone.x86.X86_REG_RIP
    return ins.address + ins.size + mem.disp


rel = {}
for addr, kind, val in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
    if kind == 8:
        rel[addr] = val
    if addr == 0x64df508:
        assert kind & 0xffffffff == 6 and val == 0
        rel[addr] = elf.get_section_by_name(".dynsym").get_symbol(kind >> 32).name
assert rel[0x64df508] == "memcpy" and rel[0x64df770] == 0x1680bd0
assert rel[0x64df480] == 0x6355830
with open("work/index/node-115-fde.tsv") as fp:
    fdes = {int(r["start_va"], 16): r for r in csv.DictReader(fp, delimiter="\t")}


def body(start):
    row = fdes[start]
    f = int(row["fde_va"], 16)
    size, back, delta, n = struct.unpack("<IIiI", read(f, 16, ".eh_frame"))
    assert size >= 12 and f+4-back == int(row["cie_va"], 16)
    assert f+8+delta == start and start+n == int(row["end_va"], 16)
    raw = read(start, n)
    ins = list(md.disasm(raw, start))
    assert sum(i.size for i in ins) == n
    print("FDE", hex(f), hex(start), n, sha(raw))
    return raw, ins


prefix = b"/home/ubuntu/hl/code_Mainnet/z_vendor/futures-util/"
paths = {m.start(): m[0] for m in re.finditer(prefix + rb"[^\0]+\.rs(?=\0)", node)}
inv = json.loads((here.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text())
crate = next(v for v in inv["vendored"] if v["directory"] == "futures-util")
facts = json.loads((here.parent / "RE-002-build-provenance/provenance-115.json").read_text())
fact = next(v for v in facts["facts"] if v["key"] == "crate.z_vendor_dir"
            and v["value"]["dir"] == "futures-util")
assert crate["version_in_path"] is fact["value"]["version_in_path"] is None
assert sorted(p[len(prefix):].decode() for p in paths.values()) == crate["source_files"]
assert len(paths) == fact["evidence"]["occurrences"] == 8
assert min(paths)+prefix.index(b"z_vendor") == int(fact["evidence"]["file_offset"], 16)
locations = {}
for a, t in rel.items():
    if t in paths:
        length, line, col = struct.unpack("<QII", read(a+8, 16, ".data.rel.ro"))
        assert length == len(paths[t]) and line and col
        locations[a] = (paths[t][len(prefix):].decode(), line, col)
assert len(locations) == 33
for coord in sorted(set(locations.values())):
    print(*coord, *(hex(a) for a, c in locations.items() if c == coord))

# Two contiguous failure blocks. Check coordinates together with message and helper.
_, select = body(0x1531260)
for pc, msg, line, col, slot in [
    (0x15314cf, b"cannot poll Select twice", 112, 42, 0x64df770),
    (0x15314e8, b"internal error: entered unreachable code", 107, 25, 0x64df730),
]:
    block = [i for i in select if pc <= i.address < pc+25]
    assert [i.mnemonic for i in block] == ["lea", "lea", "mov", "call"]
    assert [i.op_str.split(",")[0] for i in block[:3]] == ["rdi", "rdx", "esi"]
    assert read(rip(block[0]), len(msg), ".rodata") == msg
    assert locations[rip(block[1])] == ("src/future/select.rs", line, col)
    assert block[2].operands[1].imm == len(msg) and rip(block[3]) == slot
    print(hex(pc), read(pc, 25).hex(), msg, hex(rel[slot]))

archives = [
    "3d6401deb83407ab3da39eba7e33987a73c3df0c82b4bb5813ee871c19c41d48",
    "9fa08315bb612088cc391249efdc3bc77536f16c91f6cf495e6fbe85b20a4a81",
    "389ca41296e6190b48053de0321d02a77f32f8a5d2461dd38762c0593805c6d6",
]
assert len(sys.argv) == 5
for version, digest, path in zip(range(30, 33), archives, sys.argv[2:]):
    assert sha(Path(path).read_bytes()) == digest
    with tarfile.open(path) as tar:
        src = {f: tar.extractfile(f"futures-util-0.3.{version}/{f}").read()
               for f in crate["source_files"]}
    if version == 30:
        first = src
    if version == 31:
        key = "src/future/future/map.rs"
        assert first[key].replace(b"project_replace(Map::Complete)",
                                  b"project_replace(Self::Complete)") == src[key]
    sites = []
    for token in (b'unreachable!()', b'expect("cannot poll Select twice")'):
        lines = src["src/future/select.rs"].splitlines()
        [(line, col)] = [(j, s.index(token)+1) for j, s in enumerate(lines, 1) if token in s]
        sites.append((line, col))
    shift = int(version == 32)
    assert sites == [(107-shift, 25), (112-shift, 42)]
    assert src["src/future/ready.rs"] == first["src/future/ready.rs"]
    print(version, digest, "select", sites, "ready", sha(src["src/future/ready.rs"]),
          "changed vs .30", sorted(k for k in src if src[k] != first[k]))


def compare(raw, start, boxed):
    name = ".text.poll_boxed" if boxed else ".text.poll_ready"
    candidate = obj.get_section_by_name(name).data()
    assert len(candidate) == len(raw)
    rs = list(obj.get_section_by_name(".rela"+name).iter_relocations())
    offsets = [r["r_offset"] for r in rs]
    assert offsets == [38+3*boxed, 59+3*boxed, 66+3*boxed, 77+3*boxed]
    assert [r["r_info_type"] for r in rs] == [9, 2, 2, 9]
    assert all(r["r_addend"] == -4 for r in rs)
    syms = [obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"]) for r in rs]
    assert syms[0].name == "memcpy" and syms[3].name.endswith("6option13expect_failed")
    mask = {i+j for i in offsets for j in range(4)}
    diff = [i for i, (a, b) in enumerate(zip(candidate, raw)) if a != b]
    assert set(diff) <= mask, "non-relocation difference"
    ins = list(md.disasm(raw, start))
    assert [i.mnemonic for i in ins if i.group(capstone.CS_GRP_JUMP)] == ["je"]
    branch = next(i for i in ins if i.mnemonic == "je")
    assert branch.operands[0].imm == ins[-4].address and ins[-5].mnemonic == "ret"
    uses = [i for i in ins if i.mnemonic in ("lea", "call")]
    assert [i.address-start+i.disp_offset for i in uses] == offsets
    copy, msg, loc, fail = map(rip, uses)
    assert (copy, fail) == (0x64df508, 0x64df770), "wrong GOT edge"
    data = obj.get_section(syms[1]["st_shndx"]).data()
    assert data == read(msg, 29, ".rodata") == b"Ready polled after completion"
    section = obj.get_section(syms[2]["st_shndx"])
    length, line, col = struct.unpack_from("<QII", section.data(), 8)
    [r] = obj.get_section_by_name(".rela"+section.name).iter_relocations()
    assert r["r_offset"] == 0 and r["r_info_type"] == 1
    s = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    pos = s["st_value"] + r["r_addend"]
    path = obj.get_section(s["st_shndx"]).data()[pos:pos+length]
    assert path.endswith(b"futures-util-0.3.31/src/future/ready.rs")
    assert locations[loc] == ("src/future/ready.rs", line, col) == ("src/future/ready.rs", 32, 35)
    print(name, candidate.hex(), raw.hex(), "diff", diff, "outside mask", len(raw)-len(mask),
          "targets", *map(hex, (copy, msg, loc, fail)))


for caller, pc, table, poll in [
    (0x15c8150, 0x15c85d4, 0x6400878, 0x15cd4b0),
    (0x173b210, 0x173b694, 0x640dfd8, 0x173bdd0),
    (0x2b115e0, 0x2b11a64, 0x6449038, 0x2b6f100),
    (0x2e93300, 0x2e9349b, 0x645d458, 0x2e9a5e0),
]:
    boxed = poll == 0x2e9a5e0
    _, code = body(caller)
    # Reachability under ordinary call fallthrough and direct branch edges.
    by_va = {i.address: i for i in code}
    todo, seen = [caller], set()
    while todo:
        a = todo.pop()
        if a in seen or a not in by_va:
            continue
        seen.add(a)
        i = by_va[a]
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2", "int3"):
            todo.append(a+i.size)
    assert pc in seen
    ix = next(j for j, i in enumerate(code) if i.address == pc)
    assert code[ix].mnemonic == "lea" and rip(code[ix]) == table
    size, align = struct.unpack("<QQ", read(table+8, 16, ".data.rel.ro"))
    assert (size, align) == (8 if boxed else 160, 8)
    assert rel[table+24] == poll and rel[table] in fdes
    print("vtable", hex(table), hex(rel[table]), size, align, hex(poll))
    lo = pc - (101 if boxed else 74)
    end = next(i.address for i in code[ix:] if i.mnemonic == "ret")
    seq = [i for i in code if lo <= i.address <= end]
    assert seq[0].address == lo
    calls = [rip(i) for i in seq if i.mnemonic == "call" and i.op_str.startswith("qword")]
    assert calls == [0x64df480, 0x64df508] + ([0x64df480] if boxed else [])
    assert all(i.operands[0].imm in {j.address for j in code} for i in seq if i.mnemonic == "je")
    assert end in seen and seq[2].operands[1].imm == 3
    assert seq[1].operands[1].imm == (0x401 if boxed else 0x501)
    assert seq[4].op_str == "edi, 0xa0" and seq[10].op_str == "edx, 0xa0"
    if boxed:
        assert code[ix-1].op_str == "qword ptr [rax], rbx" and code[ix].op_str.startswith("rdx,")
    else:
        assert [i.op_str for i in code[ix+6:ix+8]] == ["rax, r14", "rdx, r15"]
    print(hex(lo), read(lo, end+1-lo).hex())
    print(" | ".join((i.mnemonic+" "+i.op_str).rstrip() for i in seq))
    raw, _ = body(poll)
    compare(raw, poll, boxed)
    if caller == 0x15c8150:
        for offset, reason in [(10, "non-relocation difference"), (38, "wrong GOT edge")]:
            corrupt = bytearray(raw)
            corrupt[offset] ^= 1
            try:
                compare(bytes(corrupt), poll, boxed)
            except AssertionError as e:
                assert str(e) == reason
                print("rejected poll byte XOR 1", offset, reason)
            else:
                raise ValueError("corrupt poll passed")
print("PASS")
