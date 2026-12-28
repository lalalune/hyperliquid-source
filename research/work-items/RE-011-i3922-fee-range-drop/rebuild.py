"""Static Rust fee history range cancellation comparisons for #115. MIT."""
import argparse
import os
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT / "research/work-items"
sys.path.insert(0, str(PACKETS / "RE-011-node115-evm-rpc-identity-batch-7"))
import verify as plain
from verify import SHA, batch6, digest, references, require
import unwind_compare_115 as unwind
import vaults_registry_i3925 as registry

DOC, BIN = HERE/"records.json", HERE/"rows.bin"
HARNESS = PACKETS/"RE-011-i3922-store-range/harness"
CACHE = ROOT/"work/fee-range-drop-deps"
INPUTS = [HERE/"outer.rs", HERE/"arc.rs", *sorted(p for p in HARNESS.rglob("*") if p.is_file()
          and "target" not in p.parts), Path(plain.__file__), Path(batch6.__file__), Path(unwind.__file__)]
GOT = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64e20f0: 0x1697b60}
COMMON = {"mybin..history..": 0x29eaf30, "_rjem_sdallocx": 0x64df4a0, "panic_in_cleanup": 0x64df4c0,
          "_Unwind_Resume": 0x63f0a50, "drop_slow": 0x64e20f0,
          "vec..Vec$LT$alloc..vec..Vec$LT$u128": 0x29f1000,
          "mybin..Store$GT$": 0x29e4c10, "range_query_inclusive": 0x29e7380,
          "mybin..reader..Reader$GT$": 0x29f5570}
CASES = {0x29ead00: "mybin..fees..", 0x29eaf30: "mybin..history..", 0x29f1000: "vec..Vec$LT$alloc..vec..Vec$LT$u128",
         0x29e99b0: "mybin..rows..", 0x29e4c10: "mybin..Store$GT$",
         0x29e7380: "range_query_inclusive", 0x29f5570: "mybin..reader..Reader$GT$"}
NEW = {0x29e99b0, 0x29eaf30}


def build(control):
    # Use the real locked range harness in a fresh source directory. Keep
    # dependencies cached but require newly emitted objects on every run.
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        path = Path(tmp)
        for src in INPUTS:
            if src.is_relative_to(HARNESS):
                out = path/src.relative_to(HARNESS)
                out.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, out)
        store = path/"evm_rpc/src/evm_store.rs"
        reader = path/"db/src/block_reader.rs"
        before, _ = store.read_text(encoding="utf-8").split("fn main()")
        require(before.count("pad: [u64; 10],") == 1, "store layout")
        before = before.replace("pad: [u64; 10],", "first: Reader, second: Reader,")
        source = before + INPUTS[0].read_text(encoding="utf-8")
        if control:
            source = source.replace("first: Reader,", "first: Reader, extra_reader: Reader,")
            source = source.replace("first: reader.clone(),", "first: reader.clone(), extra_reader: reader.clone(),")
        store.write_text(source, encoding="utf-8")
        reader.write_text(reader.read_text(encoding="utf-8").replace("db: Arc<u64>", "db: Arc<archive::Handle>"), encoding="utf-8")
        archive = path/"libarchive.rlib"
        subprocess.run(["rustc", "+1.95.0", "--crate-name", "archive", "--crate-type=rlib",
                        "--edition=2021", "-O", "-Coverflow-checks=yes", "-Cembed-bitcode=yes",
                        INPUTS[1], "-o", archive], check=True)
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "-j4", "-p", "mybin", "--", "--extern", f"archive={archive}", "-Csave-temps",
                        "-Clinker=true", "--remap-path-prefix=evm_rpc/src/../../base=base",
                        "--remap-path-prefix=evm_rpc/src/../../db=db", "-Cllvm-args=-inline-threshold=180"],
                       cwd=path, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(CACHE)))
        found = {}
        for obj in sorted((CACHE/"release/deps").glob("mybin-*.mybin*.rcgu.o")):
            if obj.stat().st_mtime_ns < archive.stat().st_mtime_ns:
                continue
            data = obj.read_bytes()
            unit = unwind.Object(data)
            for names, sec, pos, size in unit.functions():
                name = names[0]
                if "drop_in_place" not in name:
                    continue
                for a, key in CASES.items():
                    if key not in name or (control and a not in NEW):
                        continue
                    code, mask = unit.body(sec, pos, size)
                    refs = references(data, name)
                    require(pos == 0 and sorted(mask) == sorted((x, 4) for x, *_ in refs), "object mask")
                    require(a not in found, "ambiguous drop")
                    found[a] = name, code, refs, unit.frame(sec, pos)
        require(set(found) == (NEW if control else set(CASES)), "missing drop")
        return found


def read(t, addr, size):
    pos = t._offset(".text", addr)
    require(t._offset(".text", addr+size-1) == pos+size-1, "text extent")
    return t.data[pos:pos+size]


def roots(t):
    for slot, dest in GOT.items():
        require(int(t.slots[slot], 16) == dest, "GOT target")
    poll = 0x2a1fd20
    require(int(t.slots[0x6445590+24], 16) == poll, "fee poll vtable")
    require(int(t.slots[0x6445590], 16) == 0x29ead00, "fee drop vtable")
    require(t.fdes[0x29ead00]["end"] == 0x29ead56 and
            read(t, 0x29ead18, 5) == bytes([232])+struct.pack("<i", 0x29eaf30-0x29ead1d), "outer drop")
    calls = []
    for site, dest in [(0x2a201c9, 0x2a06530), (0x2a20457, 0x2a0acc0),
                       (0x2a20547, 0x29e7380), (0x2a20553, 0x29e4c10),
                       (0x2a2193e, 0x29e7380), (0x2a2194f, 0x29e4c10), (0x2a21977, 0x29e99b0),
                       (0x2a2086d, 0x29eaf30), (0x2a21be6, 0x29eaf30)]:
        require(poll < site < t.fdes[poll]["end"]-5 and dest in t.fdes, "call boundary")
        raw = read(t, site, 5)
        require(raw == bytes([232])+struct.pack("<i", dest-site-5), "direct call")
        calls.append(dict(site=site, destination=dest, bytes=raw.hex()))
    spans = [(0x29ead14, 0x29ead1d), (0x2a1fd95, 0x2a1fdd9), (0x2a20170, 0x2a201a7), (0x2a20404, 0x2a2045c), (0x2a2192e, 0x2a2197c)]
    return dict(poll=t.fdes[poll], calls=calls,
                spans={hex(a): read(t, a, b-a).hex() for a, b in spans})


def bindings(t, refs):
    fields = []
    for offset, kind, addend, symbol in refs:
        va, = [v for fragment, v in COMMON.items() if fragment in symbol]
        require(addend == -4 and kind == (9 if va in GOT else 4), "relocation type")
        require(va in GOT or va in t.fdes or va == 0x63f0a50, "direct callee")
        fields.append(dict(offset=offset, kind=kind, addend=addend, symbol=symbol,
                           reference=va, destination=GOT.get(va, va)))
    return fields


def place(start, body, fields):
    placed = bytearray(body)
    for field in fields:
        off = field["offset"]
        struct.pack_into("<i", placed, off, field["reference"] + field["addend"] - start - off)
    return bytes(placed)


def compare(t):
    paths, control = build(False), build(True)
    rows, blob, offsets = [], bytearray(), {}
    for start, key in CASES.items():
        name, code, refs, frame = paths[start]
        target = t.frame(start)
        end = t.fdes[start]["end"]
        body = read(t, start, end-start)
        fields = bindings(t, refs)
        for field in fields:
            dest = field["reference"]
            if dest in paths:
                require(field["symbol"] == paths[dest][0], "nested drop symbol")
        stats = plain.measure(code, body, fields)
        require(place(start, code, fields) == body, f"{key} placement")
        mode = unwind.cause(frame, target)
        require(mode in ("equal", "padding") and frame["sites"] == target["sites"]
                and frame["filters"] == target["filters"] and frame["range"] == len(code), "unwind")
        same = [a for a, rec in t.fdes.items() if rec["end"]-a == len(code)]
        matches = sorted(a for a in same if batch6.compare(code, read(t, a, len(code)),
                                                            fields)["relocation_qualified"])
        require(start in matches and (start not in NEW or matches == [start]), "extent candidates")
        plain.rejected(code[:-1], body, fields)
        plain.rejected(bytes([code[0]^1])+code[1:], body, fields)
        plain.rejected(code, body, fields[1:])
        wrong = [dict(fields[0], reference=fields[0]["reference"]+1), *fields[1:]]
        require(place(start, code, wrong) != body, "changed destination")
        if code not in offsets:
            offsets[code] = len(blob)
            blob.extend(code)
        rows.append(dict(start=start, end=end, method=key, units=16, symbol=name,
                         fde=t.fdes[start], source_offset=offsets[code], source_body_sha256=digest(code),
                         target_body_sha256=digest(body), placed_sha256=digest(place(start, code, fields)),
                         relocations=fields, unwind=mode, sites=target["sites"],
                         cfa=target["cfa"].hex(), object_cfa=frame["cfa"].hex(),
                         lsda=(target["lsda"] or b"").hex(), filters=target["filters"],
                         equal_length=len(same), matches=matches, comparison=stats))
    negative = {}
    for start, (name, code, refs, _) in control.items():
        body = read(t, start, t.fdes[start]["end"]-start)
        fields = [dict(offset=o, kind=k, addend=a) for o, k, a, _ in refs]
        plain.rejected(code, body, fields)
        result = (batch6.compare(code, body, fields) if len(code) == len(body) else
                  dict(relocation_qualified=False, reason="extent", target_length=len(body)))
        require(not result["relocation_qualified"], "control accepted")
        negative[hex(start)] = dict(symbol=name, length=len(code), body=code.hex(),
                                    relocations=refs, comparison=result)
    return rows, bytes(blob), negative


def register(rows):
    source, proof = [str(p.relative_to(ROOT)) for p in (BIN, DOC)]
    windows = []
    current = registry.load()["windows"]
    for i, row in enumerate(rows):
        if row["start"] not in NEW:
            continue
        a, end = row["start"], row["end"]
        ident = f"node115-i3922-fee-range-drop-{a:x}"
        for w in current:
            if w["target"] == "node115" and w["start"] < end and a < w["end"]:
                require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                        f"overlap {w['id']}")
        role = "archive range" if a == 0x29e99b0 else "calculation"
        windows.append(dict(id=ident, component="evm-rpc", target="node115", start=a, end=end,
            label=f"Fee history {role} future drop ({a:#x})", target_body_sha256=row["target_body_sha256"],
            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                        body_sha256=row["source_body_sha256"]),
            source_kind="First-party Rust fee-history cancellation over the locked archive reader probe",
            boundary_basis="Full FDE, fee history and vtable xrefs, call bindings and LSDA in rebuild.py",
            evidence=proof, relocations=dict(path=proof, pointer=["records", i, "relocations"])))
    registry.upsert_windows(windows, shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    target = unwind.load_target()
    require(digest(target.data) == SHA, "node")
    callers = roots(target)
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, "Linux node #115", SHA, compiler)
    rows, blob, controls = compare(target)
    require((rows, blob, controls) == compare(target), "second build")
    for r in rows:
        print("new" if r["start"] in NEW else "prior", hex(r["start"]), hex(r["end"]), r["method"],
              r["end"]-r["start"], r["comparison"]["raw_equal_bytes"],
              r["comparison"]["equal_non_relocation_bytes"], len(r["relocations"]), r["unwind"],
              len(r["sites"] or ()), len(r["matches"]), "of", r["equal_length"])
    totals = batch6.summarize([r["comparison"] for r in rows if r["start"] in NEW])
    print(totals)
    print("two builds agree", len(blob), digest(blob))
    print("control lengths", {a: r["length"] for a, r in controls.items()})
    print("rejected short body, opcode, omitted field and wrong destination for each FDE")
    doc = dict(packet=HERE.name, target_sha256=SHA, component="evm-rpc", issue=3922, compiler=compiler,
               inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in INPUTS},
               new_starts=sorted(NEW), totals=totals, records=rows, callers=callers, controls=controls)
    raw = (json.dumps(doc, indent=1, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(raw)
        BIN.write_bytes(blob)
    require(DOC.read_bytes() == raw and BIN.read_bytes() == blob, "packet drift")
    if args.register:
        register(rows)


if __name__ == "__main__":
    main()
