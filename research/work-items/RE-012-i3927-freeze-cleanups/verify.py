# SPDX-License-Identifier: MIT
"""One Rust instantiation of the node #115 freeze writer and its cleanup calls."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

import capstone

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
    from hashlib import sha256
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

ROOT = HERE.parents[2]
W = runpy.run_path(str(HERE.parent/"RE-012-i3927-thread-closure-tables/witness.py"))
import unwind_compare_115 as uc
from unwind_compare_115 import require

WRITER, TABLE = 0x4FCB590, 0x93DC60
# Fragments are from Rust v0 names. Check the full symbol on every internal edge.
FUNCTIONS = {
    "writer": ("lock5enter", WRITER, 2248),
    "request": ("9w_4fcb59000", 0x4F32FA0, 192),
    "batch": ("6OptionNtNt.*5Check", 0x5B0C670, 226),
    "receipt": ("4ItemE", 0x5B20C00, 60),
    "history": ("4HistE", 0x4F33990, 541),
    "executed": ("8ExecutedE", 0x5B1F750, 60),
    "left": ("3At8Kj1_", 0x4F2EB40, 172),
    "right": ("3At8Kj2_", 0x4F2F830, 172),
    "saved": ("5SavedE", 0x4F35280, 59),
    "replies": ("drop_in_place.*2EvE", 0x4F2FD70, 86),
    "outcome": ("7OutcomeE", 0x4F30FD0, 86),
    "timed": ("7OutcomeddE", 0x4F31F60, 86),
    "bundles": ("3VecNtNt.*2EvENtNt.*4Drop4drop", 0x5B4DAE0, 126),
    "reply": ("6Result.*3Row", 0x5B232A0, 410),
}
EXTERNAL = {
    "5apply": 0x56186C0, "3ActNt": 0x5B1D0F0, "6OpaqueKj1_": 0x5B0D830,
    "6OpaqueKj2_": 0x5B0D830, "5CheckE": 0x5B1B250, "_Unwind_Resume": 0x63F0A50,
    "_rjem_sdallocx": 0x64DF4A0, "16panic_in_cleanup": 0x64DF4C0,
}


def canonical(name):
    return re.sub(r"\.llvm\.\d+$", "", name.removeprefix(".text."))


def extract(folder):
    records = {}
    for path in sorted(folder.glob("target/release/deps/profiled_locks*.profiled_locks*.rcgu.o")):
        obj = uc.Object(path.read_bytes())
        for f in obj.functions():
            name = f[0][0]
            if "freezes" not in name:
                continue
            roles = [key for key, (pattern, _, _) in FUNCTIONS.items() if re.search(pattern, name)]
            if not roles:
                continue
            if "drop_in_place" not in name and "writer" not in roles and "bundles" not in roles:
                continue
            role, = roles
            require(role not in records and f[2] == 0, role)
            record = W["function"](obj, f)
            record["unwind"] = W["unwind"](obj.frame(f[1], 0))
            if role == "reply":
                kind, symbol, addend = obj.relocations(f[1])[58]
                _, _, section, pos, _ = obj.syms[symbol]
                require((kind, pos, addend) == (2, 0, -4) and obj.section(section) == bytes(52),
                        "reply table section")
                cases = []
                for i, (kind, ref, delta) in sorted(obj.relocations(section).items()):
                    _, _, index, start, _ = obj.syms[ref]
                    require(kind == 2 and index == f[1] and i == 4*len(cases), "case relocation")
                    cases.append(start + delta - i)
                record["cases"] = cases
            records[role] = record
    require(records.keys() == FUNCTIONS.keys(), "incomplete compiler output")
    return records


def edges(code, va):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    end, calls = va, {}
    for ins in md.disasm(code, va):
        end = ins.address + ins.size
        if ins.bytes[0] == 0xe8 and ins.size == 5:
            calls[end-va-4] = end + struct.unpack_from("<i", ins.bytes, 1)[0]
    require(end == va+len(code), "incomplete decode")
    return calls


def compare(image, records):
    bindings = {}
    for key, (pattern, va, size) in FUNCTIONS.items():
        name = canonical(records[key]["name"])
        require(re.search(pattern, name) is not None and name not in bindings, key)
        require(image.fdes[va]["end"] == va + size, "FDE extent")
        bindings[name] = va

    def resolve(symbol):
        name = canonical(symbol)
        if name in bindings:
            return bindings[name]
        if name == ".rodata." + canonical(records["reply"]["name"]):
            return TABLE
        hits = [dest for part, dest in EXTERNAL.items() if part in name]
        require(len(hits) == 1, "unbound " + name)
        return hits[0]

    require(image.slots[0x64DF4A0] == "0x635de30" and image.slots[0x64DF4C0] == "0x1680cab", "GOT")
    rows, placed, seen = {}, bytearray(), set()
    for key, (_, va, size) in FUNCTIONS.items():
        record = records[key]
        code = bytearray.fromhex(record["body"])
        target = image.body(va, size)
        unwind = W["unwind"](image.frame(va))
        different = [k for k in uc.FIELDS if record["unwind"][k] != unwind[k]]
        if key == "writer":
            require(len(code) == 2250 and len(record["fields"]) == 70 and "lsda" in different,
                    "unexpected writer comparison")
            compiled = edges(code, 0)
            actual = edges(target, va)
            fields = {f["offset"]: f for f in record["fields"] if f["kind"] == 4}
            require(list(compiled) == list(fields) and len(compiled) == len(actual), "writer calls")
            matched = []
            for f, (off, dest) in zip(fields.values(), actual.items(), strict=True):
                if "freezes" not in f["symbol"]:
                    continue
                require(dest == resolve(f["symbol"]), "writer edge")
                matched.append([f["offset"], off, dest])
                seen.add(dest)
            require(len(matched) == 13, "writer call count")
            writer = dict(start=va, target_sha256=sha256(target).hexdigest(), target_size=size,
                          compiled_size=len(code), unwind_differences=different, calls=matched)
            continue
        require(len(code) == size and not different, key + " extent or unwind")
        end, destinations = 0, []
        for f in record["fields"]:
            off, kind = f["offset"], f["kind"]
            require(end <= off <= size-4 and code[off:off+4] == bytes(4) and f["addend"] == -4,
                    "invalid rel32")
            dest = resolve(f["symbol"])
            expected = 2 if dest == TABLE else 9 if dest in (0x64DF4A0, 0x64DF4C0) else 4
            require(kind == expected, "relocation kind")
            struct.pack_into("<i", code, off, dest - va - off - 4)
            end = off + 4
            seen.add(dest)
            destinations.append(dest)
        require(code == target, key + " placed comparison")
        rows[key] = dict(start=va, size=size, offset=len(placed), sha256=sha256(code).hexdigest(),
                         destinations=destinations)
        placed.extend(code)
    require(set(bindings.values()) - {WRITER} <= seen, "unreferenced function")
    cases = records["reply"]["cases"]
    require(len(cases) == 13 and all(0 <= x < 410 for x in cases), "reply cases")
    table = struct.pack("<13i", *(FUNCTIONS["reply"][1]+offset-TABLE for offset in cases))
    pos = image._offset(".rodata", TABLE)
    require(table == image.data[pos:pos+52], "dispatch table")
    return dict(target_sha256=uc.SHA256, writer=writer, functions=rows, table=TABLE,
                table_bytes=table.hex()), bytes(placed)


def stable_names(records):
    """Ignore only private ThinLTO suffixes when replaying a fresh build."""
    normalized = {}
    names = {}

    def stable(name):
        value = re.sub(r"\.llvm\.\d+$", "", name)
        require(names.setdefault(value, name) == name, "ambiguous ThinLTO suffix")
        return value

    for role, fn in records.items():
        fields = [dict(f, symbol=stable(f["symbol"])) for f in fn["fields"]]
        normalized[role] = dict(fn, name=stable(fn["name"]), fields=fields)
    return normalized


def replay(folder, write=False):
    image = uc.load_target()
    raw = HERE/"compiler.json"
    saved = None if write else json.loads(raw.read_bytes())
    records = extract(folder) if folder else saved
    result, placed = compare(image, records)
    if write:
        raw.write_text(json.dumps(records, indent=2, sort_keys=True)+"\n")
    elif folder:
        require(stable_names(records) == stable_names(saved), "cold build changed")
    for name, data in [("placed.bin", placed), ("records.json", (json.dumps(result, indent=2)+"\n").encode())]:
        if write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    print("Linux x86-64 #115", uc.SHA256)
    print("0x4fcb590 compiled 2250 vs 2248, outstanding", result["writer"]["unwind_differences"])
    print("writer direct references to modeled operations", len(result["writer"]["calls"]))
    fields = 0
    for role, row in result["functions"].items():
        fields += len(row["destinations"])
        print(hex(row["start"]), role, row["size"], "placed and unwind equal", row["sha256"])
    print(len(placed), "placed bytes,", fields, "relocations, 13 reply cases equal")
    print("No new byte windows")


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write or args.rebuild:
        (ROOT/"work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            subprocess.run(["bash", HERE/"build.sh", tmp], check=True)
            replay(Path(tmp), args.write)
    else:
        replay(None)


if __name__ == "__main__":
    main()
