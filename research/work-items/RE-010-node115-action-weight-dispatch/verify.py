"""Check both replay weight bodies and the recursion through their GOT slots."""
from pathlib import Path
import hashlib
import json
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREVIOUS = HERE.with_name("RE-010-node115-action-delay-bindings")
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_signing_digest_115 as model
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODIES = [(0x36c5a80, 0x36c5af8, 0x64e4f20, "6weight"),
          (0x3d38680, 0x3d386bf, 0x64e8f98, "5multi"),
          (0x37bdec0, 0x37bdf60, 0x64e8fa0, "3hip")]
TABLE = 0x79b6e0


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def source():
    base = (PREVIOUS / "weight.rs").read_text()
    old = "grouped(r.3.saturating_add(r.1))"
    require(base.count(old) == 1, "fixture changed")
    start = base.index("#[inline(never)]\npub fn multi(")
    stop = base.index("#[inline(never)]\npub fn hip(")
    base = (base[:start] + base[stop:]).replace(old, "grouped(combine(r.1, r.3))")
    return base + (HERE / "arithmetic.rs").read_text()


def relocated(section, offset, kind=9, addend=-4):
    return dict(section=section, offset=offset, kind=kind, addend=addend, symbol_value=0)


def compare(target, body, fields, links, va):
    require(len(target) == len(body), "extent")
    fixed = bytearray(body)
    for field, address in zip(fields, links, strict=True):
        off = field["offset"]
        require(body[off:off+4] == bytes(4), "object field")
        # PC32 names the table, GOTPCREL names the slot for the callee.
        struct.pack_into("<i", fixed, off, address + field["addend"] - (va + off))
    require(fixed == target, "relocated bytes")


def destinations(entries, table, name, extent):
    require(len(entries) == 92 and len(table) == 368, "table shape")
    result = []
    for i, (displacement, entry) in enumerate(zip(struct.unpack("<92i", table), entries)):
        dest = TABLE + displacement - BODIES[0][0]
        require(0 <= dest < extent and entry == relocated(name, 4*i, 2, dest+4*i),
                f"destination {i}")
        result.append(dest)
    return result


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("accepted corruption")


def extract(image, obj, fixture):
    secs = sections(obj)
    by_name = {s["name"]: s for s in secs}

    def section(name):
        s = by_name[name]
        return obj[s["offset"]:s["offset"]+s["size"]]

    def relocations(name):
        symbols = section(".symtab")
        fields = []
        for off, info, addend in struct.iter_unpack("<QQq", section(".rela" + name)):
            idx = (info >> 32)*24
            shndx, value = struct.unpack_from("<HQ", symbols, idx+6)
            fields.append(dict(offset=off, kind=info & 0xffffffff, addend=addend,
                               section=secs[shndx]["name"], symbol_value=value))
        return fields

    old = json.loads((PREVIOUS / "weights.json").read_text())
    require(old["target_sha256"] == TARGET, "prior target")
    names = []
    for va, end, slot, fn in BODIES:
        require(image.exact_fde(va) == (va, end), "FDE")
        require(image.relative()[slot] == va, "GOT target")
        name, = [n for n in by_name if n.startswith(".text._ZN4wire" + fn + "17h")]
        names.append(name)
    main, multi, hip = names
    require(sha(section(hip)) == old["records"][2]["source_body_sha256"]
            and relocations(hip) == old["records"][2]["relocations"], "Hip3Deploy changed")
    table = main.replace(".text.", ".rodata.")
    expected = [[relocated(table, 26, 2), relocated(multi, 59), relocated(hip, 116)],
                [relocated(main, 10)]]
    links = [[TABLE, BODIES[1][2], BODIES[2][2]], [BODIES[0][2]]]
    records, rebuilt = [], b""
    for i, (va, end, slot, _) in enumerate(BODIES[:2]):
        target = image.blob[image.offset(va):image.offset(end-1)+1]
        body = section(names[i])
        fields = relocations(names[i])
        require(fields == expected[i], "relocation symbols, offsets, kinds, addends")
        require(target.hex() == old["records"][i]["target_hex"], "prior target body")
        compare(target, body, fields, links[i], va)
        reject(compare, target, bytes([body[0] ^ 1])+body[1:], fields, links[i], va)
        for j in range(len(fields)):
            wrong = links[i].copy()
            wrong[j] += 1
            reject(compare, target, body, fields, wrong, va)
        diffs = [k for k, (x, y) in enumerate(zip(body, target)) if x != y]
        records.append(dict(start=va, end=end, slot=slot, symbol=names[i][6:],
                            target_body_sha256=sha(target), target_hex=target.hex(),
                            source_body_sha256=sha(body), source_offset=len(rebuilt),
                            source_size=len(body), differences=diffs, relocations=fields,
                            relocation_targets=links[i]))
        rebuilt += body
    start = image.offset(TABLE)
    raw = image.blob[start:start+368]
    require(section(table) == bytes(368), "unlinked table")
    entries = relocations(table)
    extent = records[0]["source_size"]
    offsets = destinations(entries, raw, main, extent)
    for i in range(92):
        bad = entries.copy()
        bad[i] = dict(entries[i], addend=entries[i]["addend"]+1)
        reject(destinations, bad, raw, main, extent)
    records[0].update(target_table_hex=raw.hex(), table_relocations=entries,
                      destination_offsets=offsets)
    data = dict(target_sha256=TARGET, fixture_sha256=sha(fixture.encode()),
                object_sha256=sha(obj), records=records)
    return {"rebuilt.hex": rebuilt.hex()+"\n", "records.json": json.dumps(data, indent=2, sort_keys=True)+"\n"}


def main():
    image = model.load_image(expected=TARGET)
    fixture = source()
    print(HERE.name, TARGET, flush=True)
    cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-name", "wire",
           "-C", "opt-level=3", "-C", "overflow-checks=yes"]
    for attempt in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            path = Path(tmp)
            (path / "weight.rs").write_text(fixture)
            subprocess.run(cmd + ["--crate-type", "lib", "--emit=obj", "weight.rs"],
                           cwd=tmp, check=True)
            files = extract(image, (path / "wire.o").read_bytes(), fixture)
            subprocess.run(cmd + ["--test", "weight.rs", "-o", "cases"], cwd=tmp, check=True)
            subprocess.run(["./cases", "--test-threads=1"], cwd=tmp, check=True)
        for file, content in files.items():
            if attempt == 0 and sys.argv[1:] == ["--write"]:
                (HERE / file).write_text(content)
            require((HERE / file).read_text() == content, file)
            print(attempt+1, file, sha(content.encode()), flush=True)
    for row in json.loads(files["records.json"])["records"]:
        size = row["source_size"]
        print(hex(row["start"]), "extent", size, "raw equal", size-len(row["differences"]),
              "unmasked equal", size-4*len(row["relocations"]))
    print("92 destinations, 3 GOT bindings, 98 corruptions rejected per build")


if __name__ == "__main__":
    main()
