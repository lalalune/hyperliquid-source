#!/usr/bin/env python3
"""Rebuild node #115 `L1Map::insert` (direct-match form) and associated `alloc` specializations.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and read emitted objects from DIR
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: search every FDE that no other packet registers
  --self-test   verify stored replay plus 4 negative corruption controls
"""
from hashlib import sha256
import bisect
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))

spec = importlib.util.spec_from_file_location(
    "l1map_rows_rebuild", HERE.parent / "RE-001-node115-alt-l1map-rows/rebuild.py"
)
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
Target, Object, resolve = shared.insert.Target, shared.insert.Object, shared.insert.resolve

TRIPLE = "x86_64-unknown-linux-gnu"
CRATE = "foundation_l1map_wave4_probe"
MINIMUM = 150
L1MAP_CHECKS = {(60, 13), (64, 17)}


def portable(symbol):
    """Drop the probe crate disambiguator and ThinLTO promotion suffix."""
    return re.sub(
        r"\.llvm\.\d+",
        "",
        re.sub(rf"Cs[0-9A-Za-z]+_(?={len(CRATE)}{CRATE})", "", symbol),
    )


def classify(symbol):
    """Return (family, dependency) for an emitted function symbol."""
    head = symbol.split("INt", 1)[0][:70]
    if f"{CRATE}6l1_map" in head or re.match(rf"^_R[A-Za-z0-9_]*?{len(CRATE)}{CRATE}", head):
        if "13insert_direct" in symbol:
            return ("insert_direct", None)
        if "6remove" in symbol:
            return ("remove", None)
        if "5entry" in symbol:
            return ("entry", None)
        return ("l1_map_other", None)
    if "16binary_search_by" in symbol:
        return ("binary_search_by", "rust-alloc")
    if "9from_iter" in symbol:
        return ("from_iter", "rust-alloc")
    if "9bulk_push" in symbol or "DedupSortedIter" in symbol:
        return ("bulk_push", "rust-alloc")
    if "16insert_recursing" in symbol:
        return ("insert_recursing", "rust-alloc")
    if "12insert_entry" in symbol:
        return ("insert_entry", "rust-alloc")
    if "13drop_in_place" in symbol or "4drop" in symbol:
        return ("drop", "rust-alloc")
    if "5alloc" in head:
        return ("alloc_other", "rust-alloc")
    if "4core" in head:
        return ("core_other", "rust-core")
    return ("stdlib_other", "rust-alloc")


def compile_probe(directory):
    if any((directory / TRIPLE / "release/deps").glob(f"{CRATE}-*")):
        raise ValueError("Build into a directory without an older probe")
    env = {
        **os.environ,
        "CARGO_TARGET_DIR": str(directory),
        "RUSTFLAGS": "-Csymbol-mangling-version=v0",
    }
    subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "rustc",
            "--release",
            "--locked",
            "--offline",
            "--target",
            TRIPLE,
            "--",
            "-Csave-temps",
        ],
        cwd=HERE,
        env=env,
        check=True,
    )


def functions(directory):
    """All eligible probe functions: portable symbol -> (code, relocs, lsda)."""
    found, repeated, objects = {}, set(), []
    for path in sorted((Path(directory) / TRIPLE / "release/deps").glob(f"{CRATE}-*.o")):
        if path.read_bytes()[:4] == b"\x7fELF":
            obj = Object(path)
            obj.others = objects
            objects.append(obj)
    for obj in objects:
        defined = {s[0] for s in obj.symbols if s[1] == 2 and s[2]}
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or size < MINIMUM:
                continue
            pname = portable(name)
            code = bytearray(obj.content(section)[value : value + size])
            rows = []
            ok = True
            for at, sort, addend, symbol in obj.relocations(section):
                if not value <= at < value + size:
                    continue
                code[at - value : at - value + 4] = bytes(4)
                row = dict(offset=at - value, kind=sort, addend=addend, symbol=portable(symbol))
                if sort == 2 and symbol not in defined and not symbol.startswith("_R"):
                    try:
                        c = shared.constant(obj, symbol)
                        if "path" in c and c["path"].endswith("src/l1_map.rs"):
                            c["path"] = "src/l1_map.rs"
                        row.update(symbol="constant", constant=c)
                    except Exception:
                        ok = False
                        break
                rows.append(row)
            if not ok or len(rows) * 4 * 2 >= size:
                continue
            table = next((i for i, n in enumerate(obj.names) if n == ".gcc_except_table." + name), None)
            if pname in found:
                repeated.add(pname)
            found[pname] = (bytes(code), rows, obj.content(table) if table else b"")
    return {k: v for k, v in found.items() if k not in repeated}


def check_constant(target, start, row, address):
    want = row["constant"]
    if "bytes" in want:
        data = bytes.fromhex(want["bytes"])
        if target.read(address, len(data)) != data:
            raise ValueError((hex(start), row["offset"], "other constant"))
        return dict(destination=hex(address), bytes=len(data))
    size, line, column = struct.unpack("<QII", target.read(address + 8, 16))
    path = target.read(target.relative[address], size).decode()
    if want["path"] == "src/l1_map.rs":
        same = path.endswith("base/src/l1_map/entry.rs") and (line, column) in L1MAP_CHECKS
        path = "base/src/l1_map/entry.rs"
    else:
        tail = want["path"].removeprefix("library/")
        same = path.endswith("/library/" + tail) and (line, column) == (want["line"], want["column"])
        path = tail
    if not same:
        raise ValueError((hex(start), row["offset"], path, line, column, want))
    return dict(destination=hex(address), location=f"{path}:{line}:{column}")


def compare(target, start, code, rows, table):
    body = target.body(start)
    masked = {i for r in rows for i in range(r["offset"], r["offset"] + 4)}
    if len(body) != len(code) or any(a != b for i, (a, b) in enumerate(zip(code, body)) if i not in masked):
        raise ValueError(f"{start:#x} differs outside its relocation fields")
    lsda = target.fdes[start]["lsda"]
    if bool(lsda) != bool(table) or (table and target.read(lsda, len(table)) != table):
        raise ValueError(f"{start:#x} has another exception table")
    operands, seen = [], {}
    for row in rows:
        address = start + row["offset"] + struct.unpack_from("<i", body, row["offset"])[0] - row["addend"]
        if "constant" in row:
            found = check_constant(target, start, row, address)
        else:
            found = resolve(target, start, body, (row["offset"], row["kind"], row["addend"], row["symbol"]))
            if "text" in found or "location" in found:
                raise ValueError((hex(start), row["offset"], "data where code is expected"))
            if seen.setdefault((row["symbol"], row["addend"]), found) != found:
                raise ValueError(f"{start:#x} sends one symbol to two places")
        operands.append(dict(offset=row["offset"], **found))
    return body, operands


def discover(target, built):
    """Equal functions for every FDE that no other packet registers."""
    from byte_progress import load_registry

    owned = sorted(
        (w["start"], w["end"])
        for w in load_registry(ROOT)["windows"]
        if w["target"] == "node115" and HERE.name not in w.get("evidence", "")
    )
    merged = []
    for s, e in owned:
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    m_starts = [a for a, _ in merged]

    def overlaps(s, e):
        i = bisect.bisect_right(m_starts, s)
        if i > 0 and merged[i - 1][1] > s:
            return True
        if i < len(merged) and merged[i][0] < e:
            return True
        return False

    sizes = {len(code) for code, _, _ in built.values()}
    by_size = {}
    for start, row in target.fdes.items():
        sz = row["end"] - start
        if sz in sizes and not overlaps(start, row["end"]):
            by_size.setdefault(sz, []).append(start)

    found = {}
    for name in sorted(built):
        code, rows, table = built[name]
        masked = {i for r in rows for i in range(r["offset"], r["offset"] + 4)}
        sz = len(code)
        probe_idx = [i for i in (0, 1, 2, 3, sz // 3, sz // 2, sz - 2, sz - 1) if i not in masked][:6]
        for start in by_size.get(sz, []):
            if start in found:
                continue
            body = target.body(start)
            if any(body[i] != code[i] for i in probe_idx):
                continue
            try:
                compare(target, start, code, rows, table)
                found[start] = name
            except (KeyError, ValueError):
                pass
    return found


def run(directory=None, search=False):
    target = Target()
    old = json.loads((HERE / "records.json").read_bytes()) if (HERE / "records.json").exists() else None
    if directory:
        source = functions(directory)
        names = (
            discover(target, source)
            if search
            else {r["start"]: old["functions"][r["function"]]["symbol"] for r in old["records"]}
        )
    else:
        names = {r["start"]: old["functions"][r["function"]]["symbol"] for r in old["records"]}
        stored = (HERE / "bodies.bin").read_bytes()
        source = {
            f["symbol"]: (
                stored[f["source_offset"] : f["source_offset"] + f["length"]],
                f["relocations"],
                bytes.fromhex(f["exception_table"]),
            )
            for f in old["functions"]
        }

    index, rows, records, blob = {}, [], [], b""
    for start in sorted(names):
        name = names[start]
        code, relocations, table = source[name]
        fam, dep = classify(name)
        if name not in index:
            index[name] = len(rows)
            rows.append(
                dict(
                    symbol=name,
                    family=fam,
                    dependency=dep,
                    length=len(code),
                    source_offset=len(blob),
                    exception_table=table.hex(),
                    relocations=relocations,
                )
            )
            blob += code
        body, operands = compare(target, start, code, relocations, table)
        records.append(
            dict(
                start=start,
                end=start + len(body),
                function=index[name],
                family=fam,
                dependency=dep,
                source_offset=rows[index[name]]["source_offset"],
                source_size=len(code),
                target_body_sha256=sha256(body).hexdigest(),
                source_body_sha256=sha256(code).hexdigest(),
                relocations=[
                    dict(offset=r["offset"], kind=r["kind"], width=4, addend=r["addend"])
                    for r in relocations
                ],
                operands=operands,
            )
        )

    families = {}
    fp_windows = fp_bytes = dep_windows = dep_bytes = 0
    for r in records:
        sz = r["end"] - r["start"]
        row = families.setdefault(r["family"], dict(windows=0, bytes=0, dependency=r["dependency"]))
        row["windows"] += 1
        row["bytes"] += sz
        if r["dependency"] is None:
            fp_windows += 1
            fp_bytes += sz
        else:
            dep_windows += 1
            dep_bytes += sz

    report = dict(
        work_item=HERE.name,
        target="node115",
        target_sha256=shared.insert.SHA,
        compiler="rustc 1.95.0",
        totals=dict(
            functions=len(rows),
            windows=len(records),
            bytes=fp_bytes + dep_bytes,
            first_party_windows=fp_windows,
            first_party_bytes=fp_bytes,
            dependency_windows=dep_windows,
            dependency_bytes=dep_bytes,
            relocation_fields=sum(len(r["relocations"]) for r in records),
        ),
        families=dict(sorted(families.items())),
        functions=rows,
        records=records,
    )
    return report, blob


def self_test():
    """Verify stored replay plus 4 negative corruption controls."""
    target = Target()
    report, blob = run()
    stored_text = (HERE / "records.json").read_text(encoding="utf-8")
    stored_blob = (HERE / "bodies.bin").read_bytes()
    if json.dumps(report, indent=1) + "\n" != stored_text or blob != stored_blob:
        raise ValueError("Stored packet is stale")

    # Control 1: flip one non-relocation byte in a first-party body
    fp_rec = next(r for r in report["records"] if r["dependency"] is None)
    fn = report["functions"][fp_rec["function"]]
    code = bytearray(blob[fn["source_offset"] : fn["source_offset"] + fn["length"]])
    rels = fn["relocations"]
    tbl = bytes.fromhex(fn["exception_table"])
    masked = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
    flip_idx = next(i for i in range(len(code)) if i not in masked)
    bad_code = bytearray(code)
    bad_code[flip_idx] ^= 0x01
    try:
        compare(target, fp_rec["start"], bytes(bad_code), rels, tbl)
        raise AssertionError("Control 1 failed: non-relocation byte flip accepted")
    except ValueError:
        pass

    # Control 2: corrupt LSDA exception table
    bad_tbl = bytes([tbl[0] ^ 0xFF]) + tbl[1:] if tbl else b"\x01"
    try:
        compare(target, fp_rec["start"], bytes(code), rels, bad_tbl)
        raise AssertionError("Control 2 failed: corrupted LSDA accepted")
    except ValueError:
        pass

    # Control 3: corrupt a panic Location path (l1_map.rs -> wrong.rs)
    loc_rel_idx = next(
        i for i, r in enumerate(rels) if "constant" in r and "path" in r["constant"]
    )
    bad_rels = json.loads(json.dumps(rels))
    bad_rels[loc_rel_idx]["constant"]["path"] = "src/wrong.rs"
    try:
        compare(target, fp_rec["start"], bytes(code), bad_rels, tbl)
        raise AssertionError("Control 3 failed: wrong Location path accepted")
    except ValueError:
        pass

    # Control 4: corrupt a constant byte literal
    lit_rel_idx = next(
        i for i, r in enumerate(rels) if "constant" in r and "bytes" in r["constant"]
    )
    bad_rels2 = json.loads(json.dumps(rels))
    raw_lit = bytearray(bytes.fromhex(bad_rels2[lit_rel_idx]["constant"]["bytes"]))
    raw_lit[0] ^= 0xFF
    bad_rels2[lit_rel_idx]["constant"]["bytes"] = raw_lit.hex()
    try:
        compare(target, fp_rec["start"], bytes(code), bad_rels2, tbl)
        raise AssertionError("Control 4 failed: corrupted literal constant accepted")
    except ValueError:
        pass

    print(
        f"SELF-TEST PASS: {report['totals']['windows']} windows "
        f"({report['totals']['bytes']} B; FP={report['totals']['first_party_windows']}w/"
        f"{report['totals']['first_party_bytes']} B, "
        f"DEP={report['totals']['dependency_windows']}w/{report['totals']['dependency_bytes']} B), "
        f"4/4 negative controls rejected"
    )


def main():
    if "--self-test" in sys.argv:
        self_test()
        return
    directory = None
    if "--build" in sys.argv:
        directory = Path(sys.argv[sys.argv.index("--build") + 1]).resolve()
        if not any((directory / TRIPLE / "release/deps").glob(f"{CRATE}-*.o")):
            compile_probe(directory)
    elif "--use-dir" in sys.argv:
        directory = Path(sys.argv[sys.argv.index("--use-dir") + 1]).resolve()
    report, blob = run(directory, "--discover" in sys.argv)
    text = json.dumps(report, indent=1) + "\n"
    if "--write" in sys.argv and directory:
        (HERE / "records.json").write_text(text, encoding="utf-8")
        (HERE / "bodies.bin").write_bytes(blob)
    elif text != (HERE / "records.json").read_text(encoding="utf-8") or blob != (HERE / "bodies.bin").read_bytes():
        raise ValueError("The packet is stale")
    print(json.dumps(dict(**report["totals"], families=report["families"])))


if __name__ == "__main__":
    main()
