"""Offline RE-002 replay from the repository root. Never load the capture."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess as sp
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REV = "59807616e1fa2540724bfbac14d7976d7e4a3860"
NODE = Path("artifacts/node/115/hl-node")
# Fixed link map: caller, helper, caller Location, first helper Location.
PAIRS = [
    (0x15322e0, 0x1539af0, 0x63fd620, 0x63fd820),
    (0x155c720, 0x156b330, 0x63fe1b8, 0x63fe808),
    (0x4740170, 0x4740fa0, 0x6494bf8, 0x6494c40),
    (0x4751170, 0x4751410, 0x6495640, 0x6495688),
]
PATH_VA = 0x4344a8
GOT = {"slice_error_fail": (0x64df670, 0x16806c0),
       "panic_bounds_check": (0x64df620, 0x1680cbf)}
RUST = ["rustc", "+1.95.0"]
run = sp.check_output


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    version = run(RUST + ["-vV"]).decode()
    assert REV in version and "host: x86_64-unknown-linux-gnu" in version
    print(version.strip())
    src = Path(run(RUST + ["--print", "sysroot"]).decode().strip()) / "lib/rustlib/src/rust"
    pattern = (src / "library/core/src/str/pattern.rs").read_bytes()
    assert digest(pattern) == "2b463002282828eb4b5494bfb3900943e1a818e688f3ec01424f83432c452e88"
    print("pattern.rs", digest(pattern))
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        archive = Path(tmp) / "thin.a"
        run(RUST + ["--crate-type", "staticlib", "-Clto=thin", "-O", "-Ccodegen-units=1",
                    f"--remap-path-prefix={src}=/rustc/{REV}", "-o", archive, HERE / "probe.rs"],
            env=dict(os.environ, RUSTC_BOOTSTRAP="1"))
        fat = Path(tmp) / "fat.o"
        run(RUST + ["--crate-type", "staticlib", "-Clto=fat", "-O", "--emit=obj",
                    "-o", fat, HERE / "probe.rs"], env=dict(os.environ, RUSTC_BOOTSTRAP="1"))
        other = sections(ELFFile(io.BytesIO(fat.read_bytes())), "9MatchOnly")
        assert other.data_size == 475 and digest(other.data()) != "28249dbf54c9567afd057a034a0e6bbd899e43690ed2695cf2e89952227733ec"
        print("fat LTO same length, distinct helper")
        member, = [m for m in run(["ar", "t", archive]).decode().splitlines()
                   if m.startswith("thin.probe.")]
        return ELFFile(io.BytesIO(run(["ar", "p", archive, member])))


def sections(elf, key):
    sec, = [s for s in elf.iter_sections() if s.name.startswith(".text.") and key in s.name]
    print(key, sec.data_size, digest(sec.data()))
    return sec


def refs(sec):
    table = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(table["sh_link"])
    for rel in table.iter_relocations():
        sym = symbols.get_symbol(rel["r_info_sym"])
        assert sym["st_value"] == 0
        yield rel, sym


def read(name, addr, size):
    sec = node.get_section_by_name(name)
    off = addr - sec["sh_addr"]
    assert 0 <= off <= sec["sh_size"] - size
    start = sec["sh_offset"] + off
    return raw[start:start+size]


def location(sym, addr):
    loc = obj.get_section(sym["st_shndx"])
    (r, file_sym), = refs(loc)
    assert (r["r_offset"], r["r_info_type"], r["r_addend"]) == (0, 1, 0)
    data = loc.data()
    assert len(data) == 24 and data == read(".data.rel.ro", addr, 24)
    zero, size, line, column = struct.unpack("<QQII", data)
    path = obj.get_section(file_sym["st_shndx"]).data()[:size]
    assert zero == 0 and path == f"/rustc/{REV}/library/core/src/str/pattern.rs".encode()
    assert relative[addr] == PATH_VA and read(".rodata", PATH_VA, size) == path
    return f"{addr:#x}@{line}:{column}"


def cfg(body, va):
    ins = {i.address: i for i in md.disasm(body, va)}
    assert sum(i.size for i in ins.values()) == len(body)
    edges = 0
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in ins
            edges += 1
    return ins, edges


def compare(expected, actual):
    if expected != actual:
        raise ValueError("linked body differs")


def replay(sec, va, locations, peer=None):
    x = windows[va]
    code = bytearray(sec.data())
    end = va + len(code)
    assert (va, end) in frames and end == x["end"]
    actual = read(".text", va, len(code))
    assert digest(actual) == x["target_body_sha256"]
    ins, edges = cfg(actual, va)
    source = x["source"]
    with open(source["path"], "rb") as f:
        f.seek(source["offset"])
        prior = f.read(len(code))
    assert digest(prior) == source["body_sha256"]
    record = json.loads(Path(x["relocations"]["path"]).read_bytes())
    for key in x["relocations"]["pointer"][:-1]:
        record = record[key]
    assert record["unlinked_sha256"] == digest(code)
    changes = []
    bindings = []
    slots = iter(locations)
    calls = []
    for r, sym in refs(sec):
        off, kind = r["r_offset"], r["r_info_type"]
        assert r["r_addend"] == -4 and code[off:off+4] == bytes(4)
        i, = [i for i in ins.values() if i.address + i.size == va + off + 4]
        if kind == 2:
            assert i.mnemonic == "lea"
            dest = next(slots)
            bindings.append(location(sym, dest))
        elif kind == 4:
            assert peer and obj.get_section(sym["st_shndx"]).name == helper.name
            dest = peer
            assert i.mnemonic == "call" and i.operands[0].imm == peer
            calls.append(i.address)
            bindings.append(f"call->{dest:#x}")
        else:
            assert kind == 9 and i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
            name, = [key for key in GOT if sym.name.endswith(key)]
            dest, target = GOT[name]
            assert relative[dest] == target and sym.name in windows[target]["label"]
            t = windows[target]
            assert digest(read(".text", target, t["end"]-target)) == t["target_body_sha256"]
            calls.append(i.address)
            bindings.append(f"{dest:#x}->{target:#x}")
        if kind != 9:
            changes.append(dict(offset=off, kind=kind, width=4, addend=-4))
        struct.pack_into("<i", code, off, dest - (va + off + 4))
    assert next(slots, None) is None and changes == record["relocations"]
    assert calls == [i.address for i in ins.values() if i.mnemonic == "call"]
    assert len(bindings) == (3 if peer else 6)
    compare(code, actual)
    linked.extend(code)
    diffs = [k for k, (a, b) in enumerate(zip(prior, actual)) if a != b]
    assert all(any(0 <= k-r["offset"] < 4 for r in changes) for k in diffs)
    print(hex(va), len(code), "branches", edges, "prior_diff", len(diffs), *bindings, digest(code))
    if va == PAIRS[0][0]:
        for k in (0, 105, 132):
            bad = bytearray(actual)
            bad[k] ^= 1
            try:
                compare(code, bad)
            except ValueError:
                print("rejected flipped target byte", hex(va+k))
            else:
                raise AssertionError("corruption accepted")
    return len(diffs)


raw = NODE.read_bytes()
assert digest(raw) == SHA
print("node115", SHA)
inv = json.loads((HERE.parent / "RE-002-node115-vendor-inventory/inventory.json").read_bytes())
facts = json.loads((HERE.parent / "RE-002-build-provenance/provenance-115.json").read_bytes())["facts"]
assert inv["target"]["sha256"] == SHA and inv["rustc"].encode() in raw
assert all(any(f["value"] == v and f["label"] == "exact" for f in facts)
           for v in (REV, "rustc version " + inv["rustc"]))
assert not any(d["directory"] in ("core", "rust-core") for d in inv["vendored"] + inv["forks"])
print("vendor/fork directories", len(inv["vendored"]), len(inv["forks"]))
node = ELFFile(io.BytesIO(raw))
relative = {r["r_offset"]: r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_info_type"] == 8}
windows = {x["start"]: x for x in json.loads(Path("research/byte-windows/dep-rust-core-01.json").read_bytes())["windows"]}
frames = set()
with sp.Popen(["readelf", "-wf", NODE], stdout=sp.PIPE) as proc:
    for row in proc.stdout:
        if b" FDE " in row and b" pc=" in row:
            frames.add(tuple(int(a, 16) for a in row.split(b"pc=")[1].split()[0].split(b"..")))
    assert proc.wait() == 0
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
obj = build()
caller = sections(obj, "Searcher10next_match")
helper = sections(obj, "9MatchOnly")
linked = bytearray()
total = 0
for a, b, c, d in PAIRS:
    total += replay(caller, a, [c], b)
    total += replay(helper, b, [d, d-24, d-48])
print("prior differing bytes", total, "remaining 0 of", 4*(caller.data_size+helper.data_size))
assert total == 72 and len(linked) == 3624
Path("work/core-strings-linked.bin").write_bytes(linked)
