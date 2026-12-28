"""RE-001 #3914. Re-extract 21 Rust reader bodies and check their 90 complete node #115 FDEs."""
import argparse
from collections import Counter
import json
from pathlib import Path
from hashlib import sha256
import runpy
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

NAMES = HERE.parent / "RE-001-node115-five-record-names"
sys.path[:0] = [str(NAMES), str(HERE.parents[2] / "tools")]
import unwind_compare_115 as uc

R = runpy.run_path(str(NAMES / "repair.py"))
lib, sha = R["lib"], R["sha"]
PREVIOUS = NAMES / "comparison.json"
PLACED = NAMES / "placed.bin"
BUILDS = ("global-votes", "trading-state", "p05-second", "wave20")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def source():
    doc = json.loads(PREVIOUS.read_bytes())
    rows = [r for r in doc["records"] if r["component"] == "l1-shared"]
    waiting = {r["window_id"]: int(r["start"], 16) for r in R["table"]("waiting.tsv")
               if r["owner_on_main"] == "l1-shared"}
    require(doc["target_sha256"] == uc.SHA256 and len(rows) == len(waiting) == 90 and
            {r["id"]: r["start"] for r in rows} == waiting, "reader inventory")
    return rows


def frame(record):
    return json.loads(json.dumps({k: record[k] for k in (*uc.FIELDS, "sites", "filters")},
                                 default=bytes.hex))


def normalize(d):
    if d[0] in ("fn", "call"):
        d[1] = lib.short(d[1])
    elif d[0] == "obj":
        for _, sub in d[2]:
            normalize(sub)


def combine(found):
    # Distinct monomorphizations may agree on all data but call different
    # destructors. Require agreement on everything except these call names.
    result = found[0]
    for fields in zip(*(f["fields"] for f in found), strict=True):
        _, _, _, desc = fields[0]
        if desc[0] != "call":
            continue
        require(all(f[3][0] == "call" for f in fields), "inconsistent call")
        alternatives = sorted({f[3][1] for f in fields})
        for f in fields:
            f[3][1] = alternatives
    require(all(f == result for f in found), "ambiguous data or unwind")
    return result


def capture(directory, rows):
    """Select by the earlier unlinked section digest and Rust name, independent of the ELF."""
    result = {}
    for build in BUILDS:
        files = sorted((directory / (build + ".objects")).glob("*.o"))
        data = {f.name: f.read_bytes() for f in files}
        objects = R["Built"](data.items())
        frames = {}
        for row in rows:
            if row["build"] != build:
                continue
            key = row["compiled_body_sha256"]
            if key in result:
                continue
            name = lib.short(row["symbol"])
            found = []
            for obj, sym in objects.size[row["end"] - row["start"]]:
                if lib.short(sym[0]) != name:
                    continue
                code, rel = objects.function(obj, sym)
                if sha(code) != key:
                    continue
                if obj.name not in frames:
                    frames[obj.name] = uc.Object(data[obj.name])
                unwind = frame(frames[obj.name].frame(sym[3], sym[4]))
                # The Rust crate hash changes with the build directory. Keep the
                # rest of each called symbol. These are leads, not callee matches.
                for _, _, _, d in rel:
                    normalize(d)
                found.append(dict(build=build, symbol=name, code=code.hex(), fields=rel, unwind=unwind))
            require(found, f"{build}: missing {row['id']}")
            result[key] = combine(found)
    return dict(target_sha256=uc.SHA256, prior_sha256=sha(PREVIOUS.read_bytes()),
                placed_sha256=sha(PLACED.read_bytes()), functions=result)


def tables(code, rel, records):
    """Each table descriptor reaches the end of its section. Split at the next LEA."""
    md = R["capstone"]
    decoded = list(md.Cs(md.CS_ARCH_X86, md.CS_MODE_64).disasm(code, 0))
    require(sum(ins.size for ins in decoded) == len(code), "decode")
    starts = {ins.address for ins in decoded}
    ends = {ins.address + ins.size: i for i, ins in enumerate(decoded)}
    tables = []
    for (off, kind, addend, desc), row in zip(rel, records, strict=True):
        if desc[0] != "table":
            continue
        i = ends[off+4]
        require(kind == 2 and [x.mnemonic for x in decoded[i:i+4]] == ["lea", "movsxd", "add", "jmp"],
                "dispatch")
        tables.append((row["destination"], addend+4, desc[1]))
    if not tables:
        return 0
    tables.sort()
    base, _, section = tables[0]
    end = base + 4 * len(section)
    for (va, delta, suffix), stop in zip(tables, [a for a, _, _ in tables[1:]] + [end]):
        require(va-base == delta and delta % 4 == 0 and va < stop <= end and
                [rel_off+delta for rel_off in section[delta//4:]] == suffix, "table base")
        require(set(suffix[:(stop-va)//4]) <= starts, "jump table instruction boundary")
    return len(section)


def reader(nd, target, row, func, placed, wanted):
    start = row["start"]
    code, rel = bytes.fromhex(func["code"]), func["fields"]
    require(func["build"] == row["build"] and func["symbol"] == lib.short(row["symbol"]) and
            sha(code) == row["compiled_body_sha256"], "compiled reader")
    require(target.fdes[start]["end"] == row["end"] == start + len(code), "extent")
    require(frame(target.frame(start)) == func["unwind"], "unwind")
    require(all(kind in (2, 4, 9) and code[off:off+4] == bytes(4) for off, kind, _, _ in rel),
            "relocation")
    body, records = R["place"](nd, start, code, rel, wanted)
    at = row["source_offset"]
    require(body == placed[at:at+len(body)] and sha(body) == row["source_body_sha256"], "placed reader")
    counts = Counter()
    counts["table entries"] = tables(code, rel, records)
    for (_, _, _, desc), prev, new in zip(rel, row["placed"], records, strict=True):
        require(all(prev[key] == new[key] for key in ("offset", "width", "kind", "addend", "destination")),
                "field binding")
        if prev["content"].startswith("filled:"):
            require(prev == new and desc[0] == "call", "call form")
            counts[prev["content"]] += 1
            continue
        require(new["content"] == R["N"].EQUAL and desc[0] in ("obj", "bytes", "table"), "data")
        counts[desc[0]] += 1
        if prev["content"] == R["N"].PATHLINE:
            require(lib.location(desc) == nd.loc(new["destination"]) is not None, "source location")
            counts["corrected"] += 1
        else:
            if "pointers" in prev:
                prev = dict(prev, pointers=[[off, lib.short(v) if isinstance(v, str) else v]
                                            for off, v in prev["pointers"]])
            require(prev == new, "previously matching operand")
        if "repaired" in new:
            counts["names"] += 1
    counts["sites"] += len(func["unwind"]["sites"] or [])
    counts["fixed"] += len(code) - 4 * len(rel)
    counts["bytes compared"] += len(code)
    counts["windows"] += 1
    return counts


def check(doc):
    rows, placed = source(), PLACED.read_bytes()
    require(doc["target_sha256"] == uc.SHA256 and doc["placed_sha256"] == sha(placed) and
            doc["prior_sha256"] == sha(PREVIOUS.read_bytes()), "provenance")
    functions = doc["functions"]
    require(len(functions) == 21 and set(functions) == {r["compiled_body_sha256"] for r in rows},
            "reader set")
    nd, target, want = R["N"].Node(R["E"].Image()), uc.load_target(), R["fields"]()
    print("node #115", uc.SHA256)
    total = Counter()
    for build in BUILDS:
        group = Counter()
        for row in rows:
            if row["build"] == build:
                group.update(reader(nd, target, row, functions[row["compiled_body_sha256"]],
                                    placed, want[row["start"]]))
        print(build, group["windows"], "FDEs", group["corrected"], "source locations corrected")
        total.update(group)
    require((total["names"], total["corrected"], total["windows"]) == (294, 372, 90), "counts")
    print(len(functions), "compiled readers", json.dumps(total, sort_keys=True))
    return total


if __name__ == "__main__":
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path)
    args = parser.parse_args()
    saved = json.loads((HERE / "comparison.json").read_bytes())
    if args.objects:
        require(json.loads(json.dumps(capture(args.objects, source()))) == saved, "fresh objects")
    check(saved)
