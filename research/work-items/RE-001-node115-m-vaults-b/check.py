# SPDX-License-Identifier: MIT
import csv
import json
import struct
from hashlib import sha256
from pathlib import Path
from elftools.elf.elffile import ELFFile

assert __debug__
out = Path("work/m-vaults-b")
packet = "research/work-items/RE-001-node115-m-vaults-b/"
node = Path("artifacts/node/115/hl-node")


def digest(data):
    return sha256(data).hexdigest()


def read(elf, section, va, size):
    sec = elf.get_section_by_name(section)
    off = va - sec["sh_addr"]
    assert 0 <= off <= sec["sh_size"] - size
    elf.stream.seek(sec["sh_offset"] + off)
    return elf.stream.read(size)


def relas(elf):
    raw = elf.get_section_by_name(".rela.dyn").data()
    rows = list(struct.iter_unpack("<QQq", raw))
    result = {p: (info, val) for p, info, val in rows}
    assert len(result) == len(rows)
    return result


def relative(r, p):
    info, value = r[p]
    assert info == 8  # symbol zero, R_X86_64_RELATIVE
    return value


def one_edge(sec, offset, kind, addend):
    edges = obj.get_section_by_name(".rela" + sec.name)
    edge, = edges.iter_relocations()
    assert (edge["r_offset"], edge["r_info_type"], edge["r_addend"]) == (offset, kind, addend)
    sym = obj.get_section(edges["sh_link"]).get_symbol(edge["r_info_sym"])
    if kind == 2:
        start = sym["st_value"]
        storage = obj.get_section(sym["st_shndx"]).data()
        return storage[start:start + (sym["st_size"] or len(storage))]
    assert sym["st_value"] == 0
    return obj.get_section(sym["st_shndx"])


def placed(code, method, literal):
    return code[:14] + struct.pack("<i", literal - (method + 18)) + code[18:]


def literal_va(code, method):
    return method + 18 + struct.unpack_from("<i", code, 14)[0]


def table_matches(data, base, rel, original, method):
    slots = [(i, rel[base+i]) for i in range(32) if base+i in rel]
    return data == original and slots == [(24, (8, method))]


identity = digest(node.read_bytes())
assert identity == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", identity)
obj = ELFFile((out / "expected.o").open("rb"))
lib = ELFFile((out / "libexpected.so").open("rb"))
target = ELFFile(node.open("rb"))
lr, tr = relas(lib), relas(target)
root, = lib.get_section_by_name(".dynsym").get_symbol_by_name("VISITORS")
array = relative(lr, root["st_value"])
count, = struct.unpack("<Q", read(lib, ".data.rel.ro", root["st_value"]+8, 8))
assert count == 10
source = {}
for i in range(count):
    vt = relative(lr, array + 16*i + 8)
    fn = relative(lr, vt+24)
    body = read(lib, ".text", fn, 25)
    addr = literal_va(body, fn)
    length, = struct.unpack_from("<I", body, 19)
    desc = read(lib, ".rodata", addr, length)
    source[desc] = (vt, fn, addr, body)
assert len(source) == count

# Join by the complete string and PC-relative method, independent of section order.
rebuilt = {}
for sec in obj.iter_sections():
    if not sec.name.startswith(".data.rel.ro.") or sec["sh_size"] != 32:
        continue
    edges = obj.get_section_by_name(".rela" + sec.name)
    if not edges or edges.num_relocations() != 1 or edges.get_relocation(0)["r_offset"] != 24:
        continue
    method = one_edge(sec, 24, 1, 0)
    if "expected..Expected$GT$3fmt" not in method.name:
        continue
    literal = one_edge(method, 14, 2, -4)
    desc = literal
    vt, fn, addr, body = source[desc]
    code = method.data()
    assert len(code) == 25 and placed(code, fn, addr) == body
    table = read(lib, ".data.rel.ro", vt, 32)
    assert table_matches(table, vt, lr, sec.data(), fn)
    assert struct.unpack("<4Q", table) == (0, 0, 1, 0)
    rebuilt[desc] = (table, code)
    print("linked", desc.decode(), hex(vt), hex(fn), hex(addr), body.hex())
assert rebuilt.keys() == source.keys()

with open("work/index/node-115-fde.tsv") as f:
    frames = {(int(r["start_va"], 16), int(r["end_va"], 16)) for r in
              csv.DictReader(f, delimiter="\t") if r["section"] == ".text"}
windows = json.loads(Path("research/byte-windows/fp-vaults.json").read_text(encoding="utf-8"))["windows"]
methods = {}
for w in windows:
    fn = w["start"]
    if w["component"] != "vaults" or w["end"]-fn != 25:
        continue
    assert (fn, fn+25) in frames and w["relocations"] is None
    desc = w["label"].split("(")[1].split(")")[0].encode()
    table, code = rebuilt[desc]
    ref = w["source"]
    off = ref["offset"]
    previous = Path(ref["path"]).read_bytes()[off:off+25]
    assert digest(previous) == ref["body_sha256"]
    addr = literal_va(previous, fn)
    actual = read(target, ".text", fn, 25)
    assert placed(code, fn, addr) == previous == actual
    assert digest(actual) == w["target_body_sha256"]
    assert read(target, ".rodata", addr, len(desc)) == desc
    assert placed(code, fn, addr+1) != actual
    assert read(target, ".rodata", addr+1, len(desc)) != desc
    methods[fn] = (desc, addr, w["id"])
assert len(methods) == 30
rows, candidates = [], []
blob = bytearray()
relro = target.get_section_by_name(".data.rel.ro")
for ptr, (info, fn) in sorted(tr.items()):
    if fn not in methods or info != 8:
        continue
    base = ptr-24
    desc, addr, witness = methods[fn]
    table, code = rebuilt[desc]
    data = read(target, ".data.rel.ro", base, 32)
    assert table_matches(data, base, tr, table, fn)
    # Relocation-only changes must fail even for the same description in another region.
    twin = next(m for m in methods if methods[m][0] == desc and m != fn)
    assert not table_matches(data, base, {ptr: (8, twin)}, table, fn)
    assert not table_matches(data, base, {ptr: (1, fn)}, table, fn)
    assert not table_matches(data, base, {}, table, fn)
    assert not table_matches(data, base, tr, table[:16]+bytes(16), fn)
    for delta in (-32, 32):
        near = read(target, ".data.rel.ro", base+delta, 32)
        assert not table_matches(near, base+delta, tr, table, fn)
    idx = len(rows)
    rows.append(dict(address=base, description=desc.decode(), literal=addr, witness=witness,
                     linked_table=source[desc][0], linked_method=source[desc][1],
                     relocations=[dict(offset=24, width=8, kind=8, addend=fn)]))
    candidates.append(dict(id=f"node115-vaults-expected-{base:x}", target="node115",
        component="vaults", label=f"{desc.decode()} Expected vtable ({base:#x})",
        section=relro.name, address=base, size=32, target_body_sha256=digest(data),
        source=dict(path=packet+"tables.bin", encoding="binary", offset=len(blob),
                    length=32, body_sha256=digest(table)),
        source_kind="rustc 1.95.0 linked single-method Rust trait object",
        boundary_basis="Whole 32-byte input section with sole +24 method, verified in linked ELF against full FDE and literal",
        evidence=packet+"records.json",
        relocations=dict(path=packet+"records.json", pointer=["tables", idx, "relocations"])))
    blob.extend(table)
    print(hex(base), data.hex(), "RELATIVE+24", hex(fn), hex(addr), desc.decode())
assert {r["relocations"][0]["addend"] for r in rows} == methods.keys()
assert len(rows) == 47
for left, right in zip(rows, rows[1:]):
    a, b = left["address"], right["address"]
    assert a+32 <= b
    if a+32 == b:
        assert left["description"] != right["description"]
        print("neighbor swap rejected", hex(a), hex(b), left["description"], right["description"])
print(len(rows), "tables", len(blob), "raw equal bytes", len(rows)*24, "outside slots")
print("rejected per table: both neighbors, twin pointer, wrong kind, missing slot, corrupt alignment")
print("rejected per method: displaced literal reference and shifted literal")
(out/"tables.bin").write_bytes(blob)
for filename, payload in [("records", dict(sha256=identity, tables=rows)),
                          ("candidates", dict(schema_version=1, windows=[], data_windows=candidates))]:
    (out/(filename+".json")).write_text(json.dumps(payload, indent=2)+"\n", encoding="utf-8")
