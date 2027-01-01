"""Offline RE-002 Strum comparison. Compile only, never run either executable."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

P = Path(__file__).parent
ROOT = Path("src/global-constants")
V = ROOT / "vendor/strum-0.26.2"
AWS, CLI = 0x1774e40, 0x564a6f0
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LEAD = "9628de9b8791db39ceda2b119bbe13134770b56c138ec1d3af810d045c04f9bd"
MSG = b"called `Result::unwrap()` on an `Err` value"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def one(items):
    value, = items
    return value


def differences(x, y):
    assert len(x) == len(y)
    return [i for i, pair in enumerate(zip(x, y)) if pair[0] != pair[1]]


def run(*args):
    subprocess.run(args, stdout=subprocess.DEVNULL, check=True)


def object_graph(path, aws):
    with path.open("rb") as f:
        elf = ELFFile(f)
        sections = list(elf.iter_sections())
        matches = [i for i, s in enumerate(sections)
                   if s.name.startswith(".text.") and "strum..ParseError" in s.name
                   and "fmt..Debug" in s.name]
        if not matches:
            return None
        fmt = one(matches)
        # (offset, type, addend, destination section index, symbol)
        edges = {}
        for s in sections:
            if s["sh_type"] != "SHT_RELA":
                continue
            syms = sections[s["sh_link"]]
            for r in s.iter_relocations():
                sym = syms.get_symbol(r["r_info_sym"])
                edges.setdefault(s["sh_info"], []).append(
                    (r["r_offset"], r["r_info_type"], r["r_addend"],
                     sym["st_shndx"], sym.name))
        off, kind, add, lit, _ = one(edges[fmt])
        assert (off, kind, add) == (14, 2, -4)
        vt = one(i for i, es in edges.items() if sections[i].name.startswith(".data.rel.ro")
                 and len(es) == 1 and es[0][:4] == (24, 1, 0, fmt))
        if aws:
            caller = one(i for i in edges if "read_aws_name_fallback" in sections[i].name)
            es = edges[caller]
            v = one(j for j, e in enumerate(es) if e[3] == vt)
            block = es[v-1:v+3]
            start = block[0][0] - 3
            assert [(o-start, k, a) for o, k, a, _, _ in block] == [
                (3, 2, -4), (10, 2, -4), (17, 2, -4), (33, 9, -4)]
            assert sections[block[0][3]].data() == MSG
            assert "unwrap_failed" in block[-1][-1]
            assert any("AwsName" in e[-1] and "from_str" in e[-1] for e in es[:v])
            loc = block[2][3]
            assert struct.unpack_from("<II", sections[loc].data(), 16) == (295, 68)
            o, k, addend, pool, _ = one(edges[loc])
            n, = struct.unpack_from("<Q", sections[loc].data(), 8)
            assert (o, k) == (0, 1)
            assert sections[pool].data()[addend:addend+n] == b"src/aws_name.rs"
            cold = sections[caller].data()[start:start+37]
            print("fallback size", sections[caller].data_size, "cold", hex(start), cold.hex())
            print("cold PC32+3 msg +10 vtable +17 Location GOTPCREL+33 unwrap_failed A=-4")
            for addr in [0x1774092, 0x564cd72, 0x564d669]:
                diff = differences(cold, read(addr, 37))
                other = [i for i in diff if not any(o-start <= i < o-start+4
                                                    for o, *_ in block)]
                print(hex(addr), "raw offsets", diff, "outside relocations", other)
                assert other == ([25] if addr == 0x564cd72 else [])
        return sections[fmt].data(), sections[lit].data(), sections[vt].data()


def compile_graph(tmp, lead=False):
    args = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Clto=thin",
            "-Csave-temps", "--out-dir", tmp, P / "probe.rs"]
    if not lead:
        run("cargo", "+1.95.0", "build", "--quiet", "-j2", "--release", "--offline",
            "--locked", "--manifest-path", ROOT / "Cargo.toml", "--features", "node-json",
            "--config", 'profile.release.lto="thin"', "--target-dir", tmp)
        rel = tmp / "release"
        fp = json.loads(one(sorted(rel.glob(".fingerprint/strum-*/lib-strum.json"))).read_text())
        assert json.loads(fp["features"]) == ["default", "std"]
        dep = rel / "deps"
        args += ["--cfg", "aws", "-L", f"dependency={dep}"]
        for name in ["global_constants", "strum"]:
            args += ["--extern", f"{name}={one(sorted(dep.glob('lib'+name+'-*.rlib')))}"]
        pattern = "probe.global_constants*.o"
    else:
        archive = Path(sys.argv[1])
        assert sha(archive.read_bytes()) == LEAD
        with tarfile.open(archive) as t:
            for name in ["lib.rs", "additional_attributes.rs"]:
                (tmp / name).write_bytes(t.extractfile("strum-0.28.0/src/"+name).read())
        run("rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib", "--crate-name",
            "strum", "-O", tmp / "lib.rs", "--out-dir", tmp)
        args += ["--extern", f"strum={tmp}/libstrum.rlib"]
        pattern = "probe.probe*.o"
    run(*args)
    return one(g for p in sorted(tmp.glob(pattern)) if (g := object_graph(p, not lead)))


def read(addr, size):
    for lo, hi, pos in segments:
        if lo <= addr and addr+size <= hi:
            return binary[pos+addr-lo:pos+addr-lo+size]
    raise ValueError(hex(addr))


def rip(i):
    return i.address+i.size+one(o.mem.disp for o in i.operands
                                if o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP)


def check_table(raw, method, expected):
    assert raw == table and method == expected


def compare(start, data):
    # Compare separate spans and the relocation equation. Never edit code.
    assert data == literal
    target = bodies[start]
    assert target[:14] == code[:14] and target[18:] == code[18:]
    expected = anchors[start] - 4 - (start+14)
    assert struct.unpack_from("<i", target, 14)[0] == expected


def reject(label, fn, *args):
    try:
        fn(*args)
    except AssertionError:
        print("rejected", label)
        return
    raise RuntimeError(label)


binary = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(binary) == TARGET
print("node115", TARGET)
with open("artifacts/node/115/hl-node", "rb") as f:
    elf = ELFFile(f)
    segments = [(s["p_vaddr"], s["p_vaddr"]+s["p_filesz"], s["p_offset"])
                for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    relative = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(
        ".rela.dyn").data()) if k == 8}
assert all(s not in binary for s in (b"z_vendor/strum/", b"z_forks/strum/", b"strum-0.28.0"))
starts = {AWS, CLI, 0x1773fd0, 0x1775500, 0x564cce0, 0x564d390, 0x564a710, 0x1680c30}
rows = {w["start"]: w for w in json.loads(Path("research/catalogue/byte-coverage.json")
        .read_bytes())["windows"] if w["start"] in starts}
bodies = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        a = int(row["start_va"], 16)
        if a not in starts:
            continue
        pos = int(row["fde_va"], 16)+8
        delta, length = struct.unpack("<iI", read(pos, 8))
        assert pos+delta == a and a+length == int(row["end_va"], 16) == rows[a]["end"]
        bodies[a] = read(a, length)
        assert sha(bodies[a]) == rows[a]["target_body_sha256"]
        print("FDE", hex(a), length, sha(bodies[a]))
assert set(bodies) == starts
assert rows[CLI]["raw_equal_bytes"] == 21
vendor = sha(b"".join(str(p.relative_to(V)).encode()+b"\0"+hashlib.sha256(p.read_bytes()).digest()
                      for p in sorted(V.rglob("*")) if p.is_file()))
assert vendor == "67a4ee6c135792821d3ce6f78b68595df7da12a17a7bebe499c6d13a02512233"
print("vendor", vendor)
for name in ["Cargo.toml", "Cargo.lock", "src/aws_name.rs"]:
    print(name, sha((ROOT / name).read_bytes()))
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
      "capstone", cs.__version__, "pyelftools", elftools.__version__)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    code, literal, table = compile_graph(Path(tmp))
assert sha(code) == "d97bc6aeb5f32fb74f1bd38e9bc01d878ebc13e390cc17fbcb20f602d1b3aaf7"
assert literal == b"VariantNotFound" and table == struct.pack("<QQQQ", 0, 0, 1, 0)
print("0.26.2 default,std Debug", code.hex(), sha(code), "R_X86_64_PC32 +14 -4", literal.hex())
print("Debug table", table.hex(), "R_X86_64_64 +24 Debug +0")
if len(sys.argv) == 2:
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        assert compile_graph(Path(tmp), True) == (code, literal, table)
    print("0.28.0 no features", LEAD, "same code, literal, table and relocations")

ins = {a: {i.address: i for i in md.disasm(bodies[a], a)} for a in starts}
peer = ins[0x564a710][0x564a755]
assert peer.mnemonic == "lea" and read(rip(peer), 6) == b"Gossip"
anchors = {CLI: rip(peer)-len(literal), AWS: rip(ins[0x1773fd0][0x1774092])+len(MSG)}
assert binary.count(literal) == 2 and len(set(anchors.values())) == 2
for a, anchor in anchors.items():
    compare(a, read(anchor, len(literal)))
    assert differences(code, bodies[a]) == [14, 15, 16, 17]
    assert [i.mnemonic for i in ins[a].values()] == ["mov", "mov", "mov", "lea", "mov", "jmp"]
    print(hex(a), bodies[a].hex(), "raw diff", differences(code, bodies[a]),
          "S", hex(anchor), "S+A-P", anchor-4-(a+14), "placed 25/25")
    assert one(p for p, t in relative.items() if t == a) == (
        0x6411290 if a == AWS else 0x64aae18)

aws = ins[0x1773fd0]
assert relative[rip(aws[0x1774036])] == 0x1775500
assert aws[0x177403c].op_str == "al, 0x4f"
assert aws[0x177403e].mnemonic == "je" and aws[0x177403e].operands[0].imm == 0x1774092
for a, site, vt, method, filename, line, col in [
    (0x1773fd0, 0x1774092, 0x6411278, AWS, b"global_constants/src/aws_name.rs", 295, 68),
    (0x564cce0, 0x564cd72, 0x64aae00, CLI, b"node/src/hl_node.rs", 21, 5),
    (0x564d390, 0x564d669, 0x64aae00, CLI, b"node/src/hl_node.rs", 57, 5),
]:
    block = [i for p, i in ins[a].items() if site <= p < site+37]
    assert [i.mnemonic for i in block] == ["lea"]*4+["mov", "call"]
    assert [i.op_str.split(",")[0] for i in block[:5]] == ["rdi", "rcx", "r8", "rdx", "esi"]
    assert read(rip(block[0]), block[4].operands[1].imm) == MSG
    assert rip(block[1]) == vt and relative[rip(block[5])] == 0x1680c30
    assert not any(vt <= x < vt+24 for x in relative)
    check_table(read(vt, 32), relative[vt+24], method)
    loc = rip(block[2])
    n, l, c = struct.unpack("<QII", read(loc+8, 16))
    assert (read(relative[loc], n), l, c) == (filename, line, col)
    print(hex(site), filename.decode(), l, c, "rcx", hex(vt), "Debug", hex(method),
          "unwrap_failed", hex(relative[rip(block[5])]))
assert ins[0x564cce0][0x564cd1e].operands[0].imm == 0x564cd72
branch = ins[0x564d390][0x564d663]
assert branch.mnemonic == "je" and branch.address+branch.size == 0x564d669
reject("swapped CLI method RELATIVE addend", check_table, read(0x64aae00, 32),
       relative[0x6411290], CLI)
bad = bytearray(read(anchors[CLI], len(literal)))
bad[0] ^= 1
reject("CLI literal bit flip", compare, CLI, bad)
