"""Offline RE-002 httpdate comparison. Run from checkout root."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

HERE = Path(__file__).resolve().parent
PINS = {
    "1.0.3": "df3b46402a9d5adb4c86a0cf463f42e19994e3ee891101b1841f30a545cb49a9",
    "1.0.4": "62d75c6c4b2ce8385bdbe2bd2355b3df6a50f75d42b18d460d05c6e094c025b3",
}
FMT, FROM = 0x2e58750, 0x2e58960
node = Path("artifacts/node/115/hl-node").read_bytes()


def sha(data):
    return hashlib.sha256(data).hexdigest()


assert sha(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-002 #115", sha(node), "capstone", cs.__version__, "elftools", elftools.__version__)
elf = ELFFile(io.BytesIO(node))
sections = [s for s in elf.iter_sections() if s["sh_flags"] & 2]


def read(a, n):
    s, = [s for s in sections if s["sh_addr"] <= a and a+n <= s["sh_addr"]+s["sh_size"]]
    pos = a - s["sh_addr"] + s["sh_offset"]
    return node[pos:pos+n]


rels = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
        if k == 8}
frames = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    start, end, _, _, fde, *_ = line.split()
    frames[int(start, 16)] = (int(end, 16), int(fde, 16))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def cfg(a):
    end, fde = frames[a]
    delta, size = struct.unpack("<iI", read(fde+8, 8))
    assert fde+8+delta == a and size == end-a
    code = {i.address: i for i in md.disasm(read(a, size), a)}
    assert sum(i.size for i in code.values()) == size
    seen, todo = set(), [a]
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        i = code[pc]
        seen.add(pc)
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2") and pc+i.size < end:
            todo.append(pc+i.size)
    print(f"FDE {fde:x} [{a:x},{end:x}) reachable {len(seen)}/{len(code)}")
    return {pc: code[pc] for pc in sorted(seen)}


def rip(i):
    op, = [o for o in i.operands if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
    return i.address+i.size+op.mem.disp


def boundary(r):
    assert (r[0x64e89a8], r[0x64e89a0]) == (FROM, FMT)
    assert r[0x64df6f0] == 0x1680500 and r[0x6457188] == 0x2e6ea50
    assert r[0x64571d8] == r[0x64571f0] == 0x447008
    assert read(0x447008, 62).endswith(b"z_vendor/hyper/src/common/date.rs")


boundary(rels)
try:
    boundary({**rels, 0x64e89a0: FROM})
except AssertionError:
    print("rejected formatter GOT redirected to conversion")
else:
    raise AssertionError("corrupt caller accepted")
for entry, call, load, write in [(0x2e6e600, 0x2e6e632, 0x2e6e647, 0x2e6e669),
                                 (0x2e712b0, 0x2e71335, 0x2e7134d, 0x2e71377)]:
    ins = cfg(entry)
    assert [ins[p].mnemonic for p in (call, load, write)] == ["call", "mov", "call"]
    assert [rip(ins[p]) for p in (call, load, write)] == [0x64e89a8, 0x64e89a0, 0x64df6f0]
    assert [rip(i) for p, i in ins.items() if load < p < write and "rip" in i.op_str] == [0x6457170, 0x43b857]
    for p, i in ins.items():
        if call <= p <= write:
            print(f"{p:x} {i.mnemonic} {i.op_str}")
sink = cfg(0x2e6ea50)
assert sink[0x2e6ea63].op_str == "rbx, 0x1e" and rip(sink[0x2e6ea70]) == 0x64df508
dyn, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == 0x64df508]
assert elf.get_section_by_name(".dynsym").get_symbol(dyn["r_info_sym"]).name == "memcpy"
print("writer slot +24 -> 2e6ea50, length <30, memcpy")
codes = {a: cfg(a) for a in (FMT, FROM)}
assert codes[FMT][0x2e588f6].op_str == "qword ptr [rax + 0x18]"
prior = json.loads(Path("research/work-items/RE-002-node115-thinlto-constant-references/linked-comparison.json").read_text())
old = {}
for a, index, offset in [(FMT, 51, 36279), (FROM, 52, 36807)]:
    old[a] = {r["offset"] for r in prior["records"][index]["relocations"]}
    size = frames[a][0]-a
    linked = Path("research/work-items/RE-002-node115-thinlto-constant-references/linked-code.bin").read_bytes()
    assert {i for i, (x, y) in enumerate(zip(linked[offset:offset+size], read(a, size))) if x != y} == {
        i+j for i in old[a] for j in range(4)}


def pointee(obj, r):
    sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    section = obj.get_section(sym["st_shndx"])
    return section, sym["st_value"] + r["r_addend"]


ro = elf.get_section_by_name(".rodata")
robuf = ro.data()
assert ro["sh_addr"] == ro["sh_offset"]


def candidates(obj, sec, dyn):
    """Find data by content alone, without consulting node instruction operands."""
    data = sec.data()
    refs = obj.get_section_by_name(".rela" + sec.name)
    if refs is None:
        buf = robuf
        hits = []
        pos = buf.find(data)
        while pos >= 0:
            hits.append(ro["sh_addr"]+pos)
            pos = buf.find(data, pos+1)
        return hits
    leaves = []
    for r in refs.iter_relocations():
        assert r["r_info_type"] == 1
        sub, pos = pointee(obj, r)
        if not sub.name.startswith(".rodata"):
            return None  # function-bearing Debug vtable
        leaves.append(sub.data()[pos:])
    if len(leaves) == 1:
        n, line, col = struct.unpack("<QII", data[8:])
        path = leaves[0][:n]
        assert path == read(0x43e118, 58) and n == 58 and robuf.count(path) == 1
        return [a for a, ptr in dyn.items() if ptr == 0x43e118 and read(a+8, 16) == data[8:]]
    assert len(leaves) in (7, 12) and all(len(v) == 3 for v in leaves)
    assert [r["r_offset"] for r in refs.iter_relocations()] == list(range(0, len(data), 8))
    return [a for a, ptr in dyn.items() if node[ptr:ptr+3] == leaves[0]
            and all(a+8*j in dyn and read(dyn[a+8*j], 3) == v for j, v in enumerate(leaves))]


def compare(obj, a):
    token = "Display" if a == FMT else "SystemTime"
    rs, = [s for s in obj.iter_sections() if s.name.startswith(".rela.text._ZN")
           and "HttpDate" in s.name and token in s.name]
    body = obj.get_section(rs["sh_info"]).data()
    target = read(a, frames[a][0]-a)
    assert len(body) == len(target)
    mask, extra = set(), set()
    print(token, "object", sha(body), "node", sha(target))
    for r in rs.iter_relocations():
        off, kind = r["r_offset"], r["r_info_type"]
        assert kind in (2, 4, 9)
        i, = [i for p, i in codes[a].items() if p <= a+off < p+i.size]
        assert i.address+i.size == a+off+4
        dest = i.operands[0].imm if kind == 4 else rip(i)
        if kind == 2:
            sec, add = pointee(obj, r)
            hits = candidates(obj, sec, rels)
            if hits is None:
                evidence = "unresolved Debug vtable"
            elif len(hits) == 1:
                assert hits[0]+add+4 == dest
                if off in old[a]:
                    extra.add(off)
                evidence = "unique " + sec.name.split("..")[0]
                if len(sec.data()) == 24 and sec.name.startswith(".data.rel.ro"):
                    evidence += " line:col=%d:%d" % struct.unpack("<II", sec.data()[16:])
                if off == 0x2b:
                    bad = dict(rels)
                    bad[hits[0]] = bad[hits[0]+8]
                    assert hits[0] not in candidates(obj, sec, bad)
                    print("rejected first weekday pointer replaced by second")
            else:
                assert dest-add-4 in hits
                evidence = f"matching literal ({len(hits)} candidates)"
        else:
            symbol = obj.get_section(rs["sh_link"]).get_symbol(r["r_info_sym"]).name
            entry = rels[dest] if kind == 9 else dest
            assert entry in frames
            evidence = f"helper {symbol.split('.llvm')[0]} -> {entry:x} (identity open)"
        print(f"  +{off:03x} type={kind} add={r['r_addend']} -> {dest:x} {evidence}")
        mask.update(range(off, off+4))
    diff = {j for j, (x, y) in enumerate(zip(body, target)) if x != y}
    assert old[a] <= {r["r_offset"] for r in rs.iter_relocations()}
    assert diff == mask and len(mask) == (60 if a == FMT else 32)
    print("raw equal", len(body)-len(diff), "/", len(body), "non-relocation mismatches", len(diff-mask),
          "previously open now unique", sorted(map(hex, extra)))
    assert extra == ({0x2b, 0x39, 0x1ca, 0x1e8, 0x201} if a == FMT else {0x3dd, 0x3fb})
    assert len(old[a] - extra) == (4 if a == FMT else 2)
    return body, mask, extra


rust = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes"]
print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
cache = Path(os.environ.get("CARGO_HOME", Path.home()/".cargo"))/"registry/cache"
results, dates = [], []
for version, digest in PINS.items():
    name = "httpdate-" + version
    archive = next(cache.glob("*/"+name+".crate")).read_bytes()
    assert sha(archive) == digest
    with tempfile.TemporaryDirectory(dir="work") as temp:
        wd = Path(temp).resolve()
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(wd, filter="data")
        src = wd/name
        dates.append((src/"src/date.rs").read_bytes())
        print(name, digest, json.loads((src/".cargo_vcs_info.json").read_text())["git"]["sha1"])
        subprocess.run(rust + ["--crate-name=httpdate", "--crate-type=lib", "-Cembed-bitcode=yes",
                              f"--remap-path-prefix={src}=/home/ubuntu/hl/code_Mainnet/z_vendor/httpdate",
                              str(src/"src/lib.rs")], cwd=wd, check=True)
        subprocess.run(rust + ["-Clto=thin", "-Csave-temps", "-Ccodegen-units=2", "--extern",
                               "httpdate=libhttpdate.rlib", str(HERE/"probe.rs")], cwd=wd, check=True)
        path, = wd.glob("probe.httpdate.*.rcgu.o.rcgu.o")
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        results.append([compare(obj, a) for a in (FMT, FROM)])
assert dates[0].replace(b"s.len() != 22 || s[12]", b"s.len() != 22 || s[9] != b' ' || s[12]") == dates[1]
assert results[0] == results[1]
print("both release objects agree for both bodies; date.rs differs at RFC850 separator")
