"""Static Rust collector and nested cleanup comparisons for #115. MIT."""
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

DOC, BIN = HERE/"records.json", HERE/"collect.bin"
DEPS = PACKETS/"RE-011-i3918-evm-logdata-drops-raw-equal-115"
CACHE = ROOT/"work/receipt-collector-deps"
INPUTS = [HERE/"collect.rs", DEPS/"Cargo.toml", DEPS/"Cargo.lock", DEPS/"lib.rs",
          Path(plain.__file__), Path(batch6.__file__), Path(unwind.__file__)]
GOT = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
COMMON = {"_rjem_sdallocx": 0x64df4a0, "panic_in_cleanup": 0x64df4c0,
          "_Unwind_Resume": 0x63f0a50, "forget_allocation_drop_remaining": 0x27870e0,
          "InPlaceDstDataSrcBufDrop": 0x2302a30, "Drop$GT$4drop": 0x2829630,
          "drop_in_place$LT$collect..Receipt": 0x277e690,
          "drop_in_place$LT$alloc..vec..Vec": 0x2310540, "drop_in_place$LT$collect..Log": 0x2309a30}
CASES = {
    0x231d650: (16, "from_iter_in_place"),
    0x27870e0: (16, "forget_allocation_drop_remaining"),
    0x2829630: (16, "IntoIter"),
    0x277e690: (16, "Receipt"),
    0x2302a30: (1, "InPlaceDstDataSrcBufDrop"),
    0x2310540: (1, "VecLog"),
    0x2309a30: (16, "Log"),
}
NEW = {0x231d650, 0x27870e0}


def build(units):
    deps = CACHE/"release/deps"
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
             f"-Ccodegen-units={units}", "-L", f"dependency={deps}"]
    for name in ("bytes", "tikv_jemallocator"):
        lib, = sorted(deps.glob(f"lib{name}-*.rlib"))
        flags.extend(["--extern", f"{name}={lib}"])
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        path = Path(tmp)
        shutil.copyfile(INPUTS[0], path/"collect.rs")
        subprocess.run([*flags, "-Csave-temps", "-Clinker=true", "-Clto=thin", "collect.rs"],
                       cwd=path, check=True)
        found = {}
        for obj in sorted(path.glob("collect.collect*.rcgu.o")):
            data = obj.read_bytes()
            unit = unwind.Object(data)
            for names, sec, pos, size in unit.functions():
                name = names[0]
                code, mask = unit.body(sec, pos, size)
                refs = references(data, name)
                require(pos == 0 and sorted(mask) == sorted((x, 4) for x, *_ in refs), "object mask")
                found[name] = name, code, refs, unit.frame(sec, pos)
        return found


def choose(builds):
    large, small = builds[16], builds[1]
    wrapper, = [v for k, v in large.items() if "7collect8receipts17" in k]
    projection, = [s for *_, s in wrapper[2] if "from_iter_in_place" in s]
    control, = [v for k, v in large.items() if "from_iter_in_place" in k and k != projection]
    paths = {0x231d650: large[projection]}
    for parent, child in [(0x231d650, 0x27870e0), (0x231d650, 0x2829630),
                          (0x27870e0, 0x277e690), (0x277e690, 0x2309a30)]:
        key, = {s for *_, s in paths[parent][2] if any(f in s and va == child for f, va in COMMON.items())}
        paths[child] = large[key]
    guard, = [s for *_, s in large[projection][2] if "InPlaceDstDataSrcBufDrop" in s]
    require(len(large[guard][1]) == 512, "16-unit guard changed")
    paths[0x2302a30] = small[guard.split(".llvm.")[0]]
    nested, = {s for *_, s in small[guard.split(".llvm.")[0]][2] if "vec..Vec" in s}
    paths[0x2310540] = small[nested]
    return paths, control, large[guard][1]


def read(t, addr, size):
    pos = t._offset(".text", addr)
    require(t._offset(".text", addr+size-1) == pos+size-1, "text extent")
    return t.data[pos:pos+size]


def roots(t):
    for slot, dest in GOT.items():
        require(int(t.slots[slot], 16) == dest, "GOT target")
    callers = []
    for table, poll, site in [(0x6445638, 0x2a238e0, 0x2a241d9), (0x64456e0, 0x2a26d40, 0x2a279c1)]:
        require(int(t.slots[table+24], 16) == poll and poll < site < t.fdes[poll]["end"]-5, "handler")
        require(read(t, site, 5) == b"\xe8"+struct.pack("<i", 0x231d650-site-5), "direct call")
        callers.append(dict(vtable=table, poll=poll, site=site, call=read(t, site, 5).hex()))
    return callers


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
    paths, control, guard = choose({n: build(n) for n in (16, 1)})
    rows, blob, offsets = [], bytearray(), {}
    for start, (units, key) in CASES.items():
        name, code, refs, frame = paths[start]
        target = t.frame(start)
        end = t.fdes[start]["end"]
        body = read(t, start, end-start)
        fields = bindings(t, refs)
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
        rows.append(dict(start=start, end=end, method=key, units=units, symbol=name,
                         fde=t.fdes[start], source_offset=offsets[code], source_body_sha256=digest(code),
                         target_body_sha256=digest(body), placed_sha256=digest(place(start, code, fields)),
                         relocations=fields, unwind=mode, sites=target["sites"],
                         cfa=target["cfa"].hex(), object_cfa=frame["cfa"].hex(),
                         lsda=(target["lsda"] or b"").hex(), filters=target["filters"],
                         equal_length=len(same), matches=matches, comparison=stats))
    name, code, refs, _ = control
    require(len(code) == 202, "control extent")
    result = batch6.compare(code, read(t, 0x231d650, len(code)), bindings(t, refs))
    require(not result["relocation_qualified"], "identity map accepted")
    return rows, bytes(blob), dict(identity=name, body=code.hex(), comparison=result,
                                  guard16_length=len(guard), guard16_sha256=digest(guard))


def register(rows):
    source, proof = [str(p.relative_to(ROOT)) for p in (BIN, DOC)]
    windows = []
    current = registry.load()["windows"]
    for i, row in enumerate(rows):
        if row["start"] not in NEW:
            continue
        a, end = row["start"], row["end"]
        ident = f"node115-i3922-receipt-collector-{a:x}"
        for w in current:
            if w["target"] == "node115" and w["start"] < end and a < w["end"]:
                require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                        f"overlap {w['id']}")
        windows.append(dict(id=ident, component="evm-rpc", target="node115", start=a, end=end,
            dependency="rust-alloc",
            label=f"RPC receipt {row['method']} ({a:#x})", target_body_sha256=row["target_body_sha256"],
            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                        body_sha256=row["source_body_sha256"]),
            source_kind="Rust Vec in-place conversion with receipt and log layout witnesses",
            boundary_basis="Full FDE, receipt poll xrefs, call bindings and LSDA in rebuild.py",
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
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked",
                    "--manifest-path", DEPS/"Cargo.toml", "--target-dir", CACHE, "-j4"],
                   env=dict(os.environ, CARGO_PROFILE_RELEASE_LTO="thin"), check=True)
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
    print("identity control differences", controls["comparison"]["non_relocation_difference_offsets"])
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
