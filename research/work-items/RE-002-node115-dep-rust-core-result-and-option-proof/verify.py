"""Run from checkout root. Compile only. All addresses are link-time VAs."""
import csv
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("verification requires assertions")

P = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REV = "59807616e1fa2540724bfbac14d7976d7e4a3860"
OPT, RES, EXP = 0x1680c10, 0x1680c30, 0x1680bd0
PAIRS = [(0x176d380, 0x176ce80, 0x6410860), (0x4354280, 0x434fc30, 0x64876d8)]
SPAWN = 0x4e391b0
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
rust = ["rustc", "+1.95.0"]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def at(a, n):
    target.stream.seek(next(target.address_offsets(a, n)))
    data = target.stream.read(n)
    assert len(data) == n
    return data


def body(a):
    # Decode actual .eh_frame record with pcrel sdata4 initial location.
    row = index[a]
    f = int(row["fde_va"], 16)
    size, back, delta, length = struct.unpack("<IIiI", at(f, 16))
    cie = f + 4 - back
    assert size >= 12 and cie == int(row["cie_va"], 16)
    assert at(cie + 4, 4) == bytes(4) and f + 8 + delta == a
    assert a + length == int(row["end_va"], 16)
    return at(a, length)


def decode(a, data):
    ins = list(md.disasm(data, a))
    assert sum(i.size for i in ins) == len(data)
    return ins


def one(items):
    value, = items
    return value


def refs(sec):
    table = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(table["sh_link"])
    for r in table.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        idx = sym["st_shndx"]
        section = obj.get_section(idx) if isinstance(idx, int) else None
        yield r["r_offset"], r["r_info_type"], sym.name, section, sym["st_value"] + r["r_addend"]


def check_location(sec, a):
    off, kind, _, path, add = one(refs(sec))
    assert (off, kind) == (0, 1)
    data = sec.data()
    _, n, line, col = struct.unpack("<QQII", data)
    name = path.data()[add:add+n]
    assert name.startswith(f"/rustc/{REV}/library/std/".encode())
    assert at(relative[a], n) == name and at(a+8, 16) == data[8:]
    print("location", hex(a), name.decode(), line, col)


def diff(data, native):
    assert len(data) == len(native)
    return [i for i, (x, y) in enumerate(zip(data, native)) if x != y]


def compare(a, data, native):
    mismatch = diff(data, native)
    if mismatch:
        raise ValueError(f"{a:#x} mismatch {mismatch}")


def link(sec, start, end, a, destinations, helper):
    raw = sec.data()[start:end]
    native = at(a, len(raw))
    out = bytearray(raw)
    rows = [r for r in refs(sec) if start <= r[0] < end]
    assert len(rows) == len(destinations)
    for (off, kind, name, part, add), addr in zip(rows, destinations):
        i = off - start
        assert add == -4 and raw[i:i+4] == bytes(4)
        if addr == slot[helper]:
            assert kind == 9 and name in labels[helper] and name and relative[addr] == helper
        else:
            assert kind == 2
            if addr == 0x9187b9:
                assert part.data() == at(addr, 22) == b"failed to spawn thread"
            elif addr == 0x649db98:
                v = list(refs(part))
                assert [(x[0], x[1], x[4]) for x in v] == [(0, 1, 0), (24, 1, 0)]
                assert "io..error..Error" in v[0][3].name and "drop_in_place" in v[0][3].name
                assert v[1][2] and v[1][2] in labels[0x5ca5610]
                assert (relative[addr], relative[addr+24]) == (0x4e509c0, 0x5ca5610)
                assert part.data()[8:24] == at(addr+8, 16) == struct.pack("<QQ", 8, 8)
            else:
                check_location(part, addr)
        struct.pack_into("<i", out, i, addr + add - (a + i))
    compare(a, out, native)
    print(hex(a), "object", raw.hex(), "raw_diff", diff(raw, native))
    print("linked=target", out.hex(), "relocs", [(r[0]-start, hex(d)) for r, d in zip(rows, destinations)])
    return out


target = ELFFile(open("artifacts/node/115/hl-node", "rb"))
target.stream.seek(0)
assert hashlib.file_digest(target.stream, "sha256").hexdigest() == SHA
print("node115", SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
inventory = json.loads((P.parent/"RE-002-node115-vendor-inventory/inventory.json").read_text())
facts = json.loads((P.parent/"RE-002-build-provenance/provenance-115.json").read_text())["facts"]
assert inventory["target"]["sha256"] == SHA
assert one(x["value"] for x in facts if x["key"] == "rustc.commit_path") == REV
version = subprocess.check_output(rust + ["-Vv"], text=True)
assert REV in version and inventory["rustc"] in version
assert ("rustc version " + inventory["rustc"]).encode() in target.get_section_by_name(".comment").data()
print(version.strip(), "forks", [r["directory"] for r in inventory["forks"]])
root = Path(subprocess.check_output(rust + ["--print", "sysroot"], text=True).strip())
src = root/"lib/rustlib/src/rust"
for file in ["core/src/result.rs", "core/src/option.rs", "std/src/sync/once.rs", "std/src/thread/functions.rs"]:
    print(file, digest((src/"library"/file).read_bytes()))

relative = {r["r_offset"]: r["r_addend"] for r in target.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_info_type"] == 8}
slot = {a: one(k for k, v in relative.items() if v == a) for a in (OPT, RES, EXP)}
with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}
labels = {}
wanted = {OPT, RES, EXP, 0x4e509c0, 0x5ca5610}
for row in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]:
    a = row["start"]
    if a in wanted:
        assert row["raw_equal"] and digest(body(a)) == row["target_body_sha256"]
        labels[a] = row["label"]
        print("prior", hex(a), row["id"], len(body(a)), hex(slot.get(a, 0)))
assert labels.keys() == wanted
with tempfile.TemporaryDirectory(dir="work") as tmp:
    path = Path(tmp)/"probe.o"
    subprocess.run(rust + ["-O", "--crate-type=lib", "--emit=obj",
                           f"--remap-path-prefix={src}=/rustc/{REV}", str(P/"probe.rs"), "-o", str(path)], check=True)
    obj = ELFFile(path.open("rb"))
    sections = [s for s in obj.iter_sections() if s.name.startswith(".text.")]
    closure = one(s for s in sections if "call_once_force" in s.name)
    shim = one(s for s in sections if "vtable.shim" in s.name and s.data() == closure.data())
    vt = one(s for s in obj.iter_sections() if s.name.startswith(".data.rel.ro.")
             and obj.get_section_by_name(".rela"+s.name) and
             [(i, k, t.name if t else None, z) for i, k, _, t, z in refs(s)] ==
             [(24, 1, shim.name, 0), (32, 1, closure.name, 0)])
    for sh, cl, loc in PAIRS:
        tables = [k-24 for k, v in relative.items() if v == sh and relative.get(k+8) == cl]
        assert len(tables) == 5
        assert all(at(t, 24) == vt.data()[:24] and t not in relative for t in tables)
        print("Once vtables", [hex(t) for t in tables])
        for a, s in [(sh, shim), (cl, closure)]:
            data = body(a)
            assert len(data) == s.data_size == 51
            ins = decode(a, data)
            assert [(i.address-a, i.mnemonic) for i in ins if i.mnemonic in ("je", "call", "ret")] == [
                (20, "je"), (36, "ret"), (45, "call")]
            assert int(ins[5].op_str, 16) == a+37
            linked = link(s, 0, 51, a, [loc, slot[OPT]], OPT)
    bad = bytearray(data)
    bad[47] ^= 8
    try:
        compare(a, linked, bad)
    except ValueError as err:
        print("rejected corrupt GOT displacement", err)
    else:
        raise AssertionError("accepted corrupt call")

    spawn = one(s for s in sections if "5probe5spawn" in s.name)
    off = one(i for i, _, name, _, _ in refs(spawn) if "6result13unwrap_failed" in name)
    native = body(SPAWN)
    ins = decode(SPAWN, native)
    assert len(native) == 161 and spawn.data_size != len(native)
    flow = [(i.address-SPAWN, i.mnemonic, i.op_str) for i in ins if i.mnemonic in ("je", "call", "ret", "ud2")]
    print("spawn object/target", spawn.data_size, len(native), flow)
    assert (63, "je", "0x4e3920a") in flow and (142, "call", "0x4e509c0") in flow
    assert (89, "ret", "") in flow and (132, "ud2", "") in flow
    link(spawn, off-33, off+4, SPAWN+95, [0x9187b9, 0x649db98, 0x649da88, slot[RES]], RES)
    thunk = body(0x5ca5610)
    assert thunk[:2] == b"\xff\x25" and len(thunk) == 6
    got = 0x5ca5616 + struct.unpack("<i", thunk[2:])[0]
    assert relative[got] == 0x5ca7ea0
    print("Debug thunk", hex(got), hex(relative[got]), "PASS")
