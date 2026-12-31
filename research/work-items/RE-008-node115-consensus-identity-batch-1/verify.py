"""RE-008 #3926. Whole B-tree encoders against the authenticated #115 ELF."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.with_name("RE-008-node115-consensus-signing-bindings")
sys.path.insert(0, str(BASE))
import verify as old
from verify import check, sha

BUILD = old.FLAGS + old.LIB[:-4] + ["--emit=llvm-bc", "-o", "writers.bc", old.SOURCE]
ROLES = ("tree", "keys", "tree_size", "set_size")


def build(path):
    source = path / old.SOURCE
    source.parent.mkdir(parents=True)
    shutil.copyfile(BASE / "write.rs", source)
    subprocess.run(BUILD[:len(old.FLAGS)] + [old.REMAP] + BUILD[len(old.FLAGS):], cwd=path, check=True)
    results = [sha((path / "writers.bc").read_bytes())]
    for mode in ("baseline", "scheduled"):
        subprocess.run([sys.executable, "-B", HERE / "compile.py", mode], cwd=path, check=True)
        results.append((path / "writers.o").read_bytes())
    return results


def resolve(body, start, sites):
    linked = bytearray(body)
    for r in sites:
        off = r["offset"]
        opcode = {2: b"\x48\x8d\x3d", 4: b"\xe8", 41: b"\xff\x15"}[r["type"]]
        check(body[:off].endswith(opcode) and body[off:off+4] == bytes(4), "operand")
        struct.pack_into("<i", linked, off, r["destination"] + r["addend"] - start - off)
    return bytes(linked)


def analyze(target, builds):
    bitcode, before, after = builds
    baseline, obj = old.Object(before), old.Object(after)
    prior = json.loads((BASE / "records.json").read_text())
    rows = {r["name"]: r for r in prior["records"] + list(prior["related"].values())}
    data, records, excerpts = {}, [], bytearray()
    for name in ROLES:
        previous = rows[name]
        start = old.VA[name]
        actual = target.body(start)
        token, size, deps = old.GRAPH[name]
        old_body = baseline.body(baseline.function(token, size)[1])
        check(sha(old_body) == previous["source_body_sha256"], "baseline changed")
        check(len(actual) == size + 18 and sha(actual) == previous["target_body_sha256"], name)
        symbol, section = obj.function(token, len(actual))
        body = obj.body(section)
        sites, relocations = [], []
        for dep, ref, rela in zip(deps.split(), previous["sites"], obj.relocs(section), strict=True):
            offset, kind, addend, sym, index, value = rela
            check(ref["role"] == dep and ref["destination"] == old.VA[dep], "prior edge")
            check(addend == -4 and value == 0, "sub-symbol or addend")
            if dep in old.LOCATIONS:
                check(kind == 2, "PC32")
                data[dep] = old.location(obj, index, target, dep)
            elif dep in ("unwrap", "overflow"):
                check(kind == 41 and not index and sym == ref["symbol"], "GOTPCRELX")
                check(target.relative[old.VA[dep]] == old.SLOTS[old.VA[dep]], "GOT slot")
            else:
                check(kind == 4 and index and sym == ref["symbol"], "PLT32")
                check(obj.names[index] == ".text." + sym, "helper section")
            relocations.append(dict(offset=offset, type=kind, width=4, addend=addend))
            sites.append(dict(**relocations[-1], symbol=sym, role=dep, destination=old.VA[dep]))
        result = old.compare(body, actual, relocations)
        linked = resolve(body, start, sites)
        check(result["relocation_qualified"] and linked == actual, "full prediction")
        damaged = bytes([body[0] ^ 1]) + body[1:]
        check(not old.compare(damaged, actual, relocations)["relocation_qualified"], "opcode")
        for r in sites:
            for field in ("destination", "addend"):
                changed = [dict(s, **{field: s[field]+1}) if s is r else s for s in sites]
                check(resolve(body, start, changed) != actual, "wrong binding")
        records.append(dict(name=name, start=start, end=start+len(actual),
                            target_body_sha256=sha(actual), source_symbol=symbol,
                            source_offset=len(excerpts), source_length=len(body),
                            source_body_sha256=sha(body), prediction_sha256=sha(linked),
                            baseline_length=size, baseline_sha256=sha(old_body),
                            comparison=result, relocations=relocations, sites=sites))
        excerpts.extend(body)
        print(f'{start:#x} {name} {size} -> {len(body)}, {result["raw_equal_bytes"]} raw, '
              f'{result["non_relocation_bytes"]} unmasked, {len(sites)} bindings, exact at fixed VAs')
    check(set(data) == set(old.LOCATIONS), "location coverage")
    return dict(target_sha256=old.SHA, source_sha256=sha((BASE / "write.rs").read_bytes()),
                build=BUILD, bitcode_sha256=bitcode, baseline_object_sha256=sha(before),
                scheduled_object_sha256=sha(after), locations=data, records=records), excerpts


def main():
    work = old.ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as first, tempfile.TemporaryDirectory(dir=work) as second:
        builds = build(Path(first))
        check(builds == build(Path(second)), "two fresh builds")
    doc, code = analyze(old.Target(), builds)
    upstream = HERE.with_name("RE-008-node115-consensus-tree-writers")
    associated = json.loads((upstream / "associated.json").read_bytes())
    check(associated["target_sha256"] == old.SHA, "ThinLTO target")
    other = (upstream / "associated.bin").read_bytes()
    for row in doc["records"]:
        peer, = [r for r in associated["records"] if r["start"] == row["start"]]
        a, b, n = row["source_offset"], peer["source_offset"], row["source_length"]
        check(peer["end"] == row["end"] and code[a:a+n] == other[b:b+n], "ThinLTO section")
        check(peer["relocations"] == [dict(r, type=9) if r["type"] == 41 else r
                                      for r in row["relocations"]], "ThinLTO operands")
    for name, result in (("records.json", json.dumps(doc, indent=2, sort_keys=True)), ("rebuilt.hex", code.hex())):
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_text(result + "\n")
        check(path.read_bytes() == (result + "\n").encode(), name)
    print("PASS two builds, original extents, #115 FDEs, opcode, destination and addend controls")


if __name__ == "__main__":
    main()
