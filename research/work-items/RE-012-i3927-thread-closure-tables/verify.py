"""Compare #115 supervisor thread tables and the client-block callback pair."""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

sys.path.insert(0, str(HERE))
import witness
from witness import BASE, CASES, ROOT, require
from unwind_compare_115 import SHA256, load_target
import byte_progress as bp

VT = runpy.run_path(str(BASE/"RE-012-i3927-debug-vtables/verify.py"))
CENSUS = runpy.run_path(str(BASE/"RE-012-i3927-thread-forever-census/verify.py"))
SHARD = ROOT/"research/data-windows/fp-node-runtime-thread-closures.json"
# Addresses are #115 placements, not values obtained by linking the probe.
BINDINGS = {
    "..Worker$": (4, 0x2AAEA40),
    "..Receiver$": (4, 0x2A93270),
    "..Output$": (4, 0x2AC6C80),
    "_Unwind_Resume": (4, 0x63F0A50),
    "panic_in_cleanup": (9, 0x64DF4C0),
    "run": (9, 0x64E71D0),
}
# Six methods have a different extent in the corresponding constructor build.
DIFFERENT = {
    0x4E4CBB0: (2506, 2795), 0x5A35F50: (19, 14035), 0x5A579D0: (305, 276),
    0x5A34440: (439, 3935), 0x5A5BA50: (134, 123), 0x5A35480: (1796, 2760),
}


def client_placement(image, address, obj, target):
    code = bytearray.fromhex(obj["body"])
    refs = []
    for field in obj["fields"]:
        (key, (kind, dest)), = [(k, v) for k, v in BINDINGS.items() if k in field["symbol"]]
        pos = field["offset"]
        require(field["kind"] == kind and field["addend"] == -4, "client field")
        require(code[pos:pos+4] == bytes(4), "prefilled field")
        struct.pack_into("<i", code, pos, dest + field["addend"] - (address + pos))
        ref = dict(offset=pos, target=dest, binding=key)
        if kind == 9:
            indirect = int(image.slots[dest], 16)
            require(indirect == (0x5A6E1E0 if key == "run" else 0x1680CAB), "GOT")
            ref["indirect"] = indirect
        refs.append(ref)
    require(code == target, "client placement")
    return dict(body=code.hex(), destinations=refs)


def compare_code(image, address, obj, client=False):
    source = bytes.fromhex(obj["body"])
    size = image.fdes[address]["end"] - address
    target = image.body(address, size)
    row = dict(address=address, target_size=size, target_sha256=sha256(target).hexdigest(),
               source_size=len(source), source_sha256=sha256(source).hexdigest())
    if address in DIFFERENT:
        require((len(source), size) == DIFFERENT[address], "extent drift")
        row["result"] = "unequal extent"
        return row
    score = bp.compare(source, target, obj["fields"])
    require(score["relocation_qualified"], f"code at {address:#x}")
    row.update(result="equal outside fields", comparison=score)
    if client:
        row["unwind"] = witness.unwind(image.frame(address))
        require(row["unwind"] == obj["unwind"], "client unwind")
        row["placement"] = client_placement(image, address, obj, target)
    return row


def constructor(image, role, obj):
    name, size, field, addr, start = CASES[role]
    code = bytes.fromhex(obj["body"])
    require(name in obj["name"] and len(code) == size, "constructor")
    ref, = [f for f in obj["fields"] if f["offset"] == field]
    require(ref["kind"] == 2 and ref["symbol"].startswith(".data.rel.ro"), "constructor PC32")
    require(ref["addend"] + 4 == (176 if role == "artifact" else 0), "section offset")
    if start is None:
        return dict(inlined=True)
    proof = compare_code(image, start, obj)
    require(VT["displacement"](image.body(start, size), start, field) == addr, "constructor destination")
    return dict(field=field, **proof)


def compare(image, dyn, compiler):
    tables, windows, blob = [], [], bytearray()
    evidence = str((HERE/"records.json").relative_to(ROOT))
    require({r[3] for r in CASES.values()} == set(CENSUS["VTABLES"]), "thread set")
    for role, (_, _, _, addr, _) in CASES.items():
        drop, size, align, method = CENSUS["VTABLES"][addr]
        obj = compiler["tables"][role]
        parent = constructor(image, role, obj["parent"])
        raw = bytes.fromhex(obj["body"])
        require(raw == struct.pack("<4Q", 0, size, align, 0), "capture layout")
        pos = image._offset(".data.rel.ro", addr)
        target = image.data[pos:pos+32]
        require([m["offset"] for m in obj["methods"]] == ([0, 24] if drop else [24]), "slots")
        methods, fields = [], []
        for m in obj["methods"]:
            offset = m["offset"]
            pattern = "drop_in_place" if offset == 0 else "FnOnce40call_once"
            require(pattern in m["name"] and (m["kind"], m["addend"]) == (1, 0), "object slot")
            dest = drop if offset == 0 else method
            fields.append(dict(offset=offset, width=8, kind=8, addend=dest))
            methods.append(compare_code(image, dest, m, role == "client"))
        result = bp.compare_data(raw, target, fields, dyn, addr)
        require(result["raw_equal"] and result["relocation_qualified"], "table")
        windows.append(dict(
            id=f"node115-runtime-thread-{addr:x}", component="node-runtime", target="node115",
            label=f"{role} supervisor FnOnce table at {addr:#x}", section=".data.rel.ro",
            address=addr, size=32, target_body_sha256=sha256(target).hexdigest(),
            source=dict(path=str((HERE/"tables.bin").relative_to(ROOT)), encoding="binary",
                        offset=len(blob), length=32, body_sha256=sha256(raw).hexdigest()),
            source_kind="Rust 1.95.0 closure table with #115 RELATIVE addends",
            boundary_basis="Boxed FnOnce coercion, launcher argument and dynamic relocations",
            evidence=evidence, relocations=dict(path=evidence, pointer=["tables", len(tables), "relocations"])))
        tables.append(dict(address=addr, role=role, body=raw.hex(), relocations=fields,
                           comparison=result, methods=methods, constructor=parent))
        blob.extend(raw)
    return tables, bytes(blob), dict(schema_version=1, windows=[], data_windows=windows)


def reproducible(obj):
    # Cargo assigns a new crate identifier to the temporary artifact crate.
    # Keep both failed callback builds verbatim. Only its slot identity is
    # compared across builds. Never trim a method for a code comparison.
    doc = deepcopy(obj)
    item = doc["tables"]["artifact"]
    call = item["methods"][1]
    require(len(bytes.fromhex(call["body"])) != 2795, "review new artifact extent")
    for key in ("body", "fields"):
        del call[key]
    for method in [item["parent"], *item["methods"]]:
        for rec, key in [(method, "name"), *((f, "symbol") for f in method.get("fields", []))]:
            rec[key] = re.sub(r"17h[0-9a-f]{16}E$", "E", rec[key])
            rec[key] = re.sub(r"^\.Lanon\.[0-9a-f]{32}\.", ".Lanon.", rec[key])
    return doc


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    image = load_target()
    dyn = VT["dynamic"](image)
    errors, census = CENSUS["check"](CENSUS["Image"](image.data))
    require(not errors and json.loads(json.dumps(census)) ==
            json.loads((CENSUS["HERE"]/"records.json").read_bytes()), "launch census")
    path = HERE/"compiler.json"
    obj = json.loads(path.read_bytes())
    repeated = json.loads((HERE/"artifact-repeat.json").read_bytes())
    require(len(bytes.fromhex(repeated["methods"][1]["body"])) == 2630, "second artifact build")
    require(reproducible(obj)["tables"]["artifact"] ==
            reproducible(dict(tables=dict(artifact=repeated)))["tables"]["artifact"], "artifact repeat")
    if args.rebuild:
        fresh = witness.rebuild()
        require(reproducible(fresh) == reproducible(obj), "rebuild drift")
        print("Fresh build matched, excluded artifact callback length",
              len(bytes.fromhex(fresh["tables"]["artifact"]["methods"][1]["body"])))
    require(obj["client_sha256"] == sha256((HERE/"clients.rs").read_bytes()).hexdigest(), "client source")
    tables, blob, shard = compare(image, dyn, obj)
    controls = VT["controls"](tables, dyn)
    record = dict(target_sha256=SHA256, sites=census["sites"], tables=tables, controls=controls)
    for name, payload in [(path, obj), (HERE/"records.json", record), (HERE/"tables.bin", blob), (SHARD, shard)]:
        raw = payload if isinstance(payload, bytes) else (json.dumps(payload, indent=2)+"\n").encode()
        if args.write:
            name.write_bytes(raw)
        require(name.read_bytes() == raw, name.name)
    print("RE-012 #3927 Linux x86-64 #115", SHA256)
    print(len(record["sites"]), "launch sites", len(tables), "tables", len(blob), "raw-equal bytes")
    for table in tables:
        print(hex(table["address"]), table["role"])
        for m in table["methods"]:
            print(" ", hex(m["address"]), m["source_size"], "vs", m["target_size"], m["result"])
    print("Rejected mutations", controls)


if __name__ == "__main__":
    main()
