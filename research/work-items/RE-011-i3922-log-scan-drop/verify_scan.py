"""RE-011 #3922. Static eth_getLogs inner scan cancellation comparison. MIT."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

from probe import HERE, INPUTS, PACKETS, compile_probe, dependencies, source

sys.path.insert(0, str(PACKETS / "RE-011-i3922-call-result"))
from check_result import (RESUME, byte_progress, check_plt, digest, direct,
                          readers, registry, require, rpc, unwind)

BIN, DOC = HERE / "scan.bin", HERE / "records.json"
START, END, OUTER, POLL = 0x29e8830, 0x29e8b71, 0x29eab90, 0x2a2cb70
VTABLE, LEA = 0x64458a0, 0x2d077f8
# Each symbol class has one binding. RIP-relative references to allocator
# slots include two register loads in addition to indirect calls.
GOT = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64e21f8: 0x5ce88c0, 0x64e01f8: 0x5bb59d0}
SYMBOLS = {
    "_rjem_sdallocx": 0x64df4a0,
    "16panic_in_cleanup": 0x64df4c0,
    "Arc$LT$T$C$A$GT$9drop_slow": 0x64e21f8,
    "RawMutex9lock_slow": 0x64e01f8,
    "18add_permits_locked": 0x5ce5310,
    "Reader..range_query_inclusive": 0x29e7380,
    "drop_in_place$LT$tokio..sync..semaphore..Semaphore..acquire_owned": 0x29f5390,
    "drop_in_place$LT$tokio..time..timeout..Timeout": 0x29e4430,
    "drop_in_place$LT$model..Filter$GT$": 0x29ee290,
    "vec..Vec$LT$alloc..vec..Vec$LT$$u5b$u8$u3b$$u20$256": 0x29f2cc0,
    "vec..Vec$LT$model..Log": 0x29f1610,
    "drop_in_place$LT$model..Log": 0x230bfa0,
    "OwnedSemaphorePermit$C$f64": 0x29e0f20,
    "_Unwind_Resume": RESUME,
}


def roots(image):
    op = image.read(LEA, 7, ".text")
    require(op == b"\x48\x8d\x05" + struct.pack("<i", VTABLE - LEA - 7), "getLogs table")
    require(image.read(VTABLE+8, 16, ".data.rel.ro") == struct.pack("<QQ", 0x798, 8), "size and align")
    require((image.relative[VTABLE], image.relative[VTABLE+24]) == (OUTER, POLL), "dispatch")
    calls = direct(image, OUTER, START, 1) + direct(image, POLL, START, 2)
    require(calls == [0x29eabae, 0x2a2d0f1, 0x2a2f058], "scan xrefs")
    require(image.read(0x29eaba7, 7, ".text") == bytes.fromhex("488dbb18020000"), "scan offset")
    require(image.fdes[START] == END and image.fdes[POLL] == 0x2a2f0c7, "FDEs")
    return dict(lea=LEA, vtable=VTABLE, outer=OUTER, poll=POLL, calls=calls,
                permit_poll=direct(image, POLL, 0x2a04070, 1),
                range_poll=direct(image, POLL, 0x2a0acc0, 1), resume=check_plt(image))


def extract(objects):
    found = []
    for data in objects:
        unit = unwind.Object(data)
        for names, sec, pos, size in unit.functions():
            name = names[0]
            if "drop_in_place$LT$model..scan.." in name:
                body, mask = unit.body(sec, pos, size)
                refs = rpc.references(data, name)
                require(pos == 0 and sorted(mask) == [(o, 4) for o, *_ in refs], "object fields")
                fields = [dict(offset=o, kind=k, addend=a, symbol=s) for o, k, a, s in refs]
                found.append((name, body, fields, unit.frame(sec, pos)))
    root, = found
    return root


def bind(fields):
    seen = {}
    for field in fields:
        symbol = field["symbol"]
        ref, = [r for fragment, r in SYMBOLS.items() if fragment in symbol]
        require(seen.setdefault(ref, symbol) == symbol, "ambiguous symbol")
        field.update(reference=ref, destination=GOT.get(ref, ref))
    require(set(seen) == set(SYMBOLS.values()), "incomplete bindings")


def place(image, body, fields):
    result = bytearray(body)
    for field in fields:
        ref, dest = field["reference"], field["destination"]
        kind = 9 if ref in GOT else 4
        require((field["kind"], field["addend"]) == (kind, -4), "RELA type")
        require((ref not in GOT or image.relative[ref] == dest)
                and (dest == RESUME or dest in image.fdes), "callee")
        x = field["offset"]
        require(body[x:x+4] == bytes(4), "RELA field")
        struct.pack_into("<i", result, x, ref-START-x-4)
    return bytes(result)


def verify(image, target, body, fields):
    code = image.read(START, END-START, ".text")
    require(len(fields) == 24, "relocations")
    rebound = [{k: r[k] for k in ("offset", "kind", "addend", "symbol")} for r in fields]
    bind(rebound)
    require(fields == rebound, "changed binding")
    stats = byte_progress.compare(body, code, fields)
    require(stats["relocation_qualified"] and place(image, body, fields) == code, "placement")
    same = [a for a, f in target.fdes.items() if f["end"]-a == len(body)]
    matches = [a for a in same if byte_progress.compare(
        body, image.read(a, len(body), ".text"), fields)["relocation_qualified"]]
    require(matches == [START], "ambiguous candidate")
    require(not byte_progress.compare(body, code, fields[1:])["relocation_qualified"], "missing field")
    require(not byte_progress.compare(body, bytes([code[0] ^ 1]) + code[1:],
                                      fields)["relocation_qualified"], "opcode")
    try:
        byte_progress.compare(body[:-1], code, fields)
    except ValueError:
        pass
    else:
        raise ValueError("short body")
    changed = bytearray(code)
    off = fields[0]["offset"]
    struct.pack_into("<i", changed, off, 0x29e4430 - START - off - 4)
    require(byte_progress.compare(body, changed, fields)["relocation_qualified"]
            and place(image, body, fields) != changed, "redirected range cleanup")
    frame = target.frame(START)
    return dict(start=START, source_offset=0, end=END, fde=target.fdes[START], source_body_sha256=digest(body),
                target_body_sha256=digest(code), placed_sha256=digest(place(image, body, fields)),
                relocations=fields, cfa=frame["cfa"].hex(), cie=frame["cie"].hex(),
                lsda=frame["lsda"].hex(), personality=frame["personality"], sites=frame["sites"],
                filters=frame["filters"], matches=matches, equal_length=len(same), **stats)


def negative(image, body, fields):
    stats = byte_progress.compare(body, image.read(START, END-START, ".text"), fields)
    require(not stats["relocation_qualified"] and len(fields) == 24, "bloom stride control")
    return dict(bloom_bytes=128, body=body.hex(), relocations=fields, **stats)


def rebuild(work, image, target):
    flags = dependencies(work)
    candidate = extract(compile_probe(work, flags))
    require(candidate == extract(compile_probe(work, flags)), "second build")
    symbol, body, fields, frame = candidate
    require(not unwind.differences(frame, target.frame(START))
            and frame["sites"] == target.frame(START)["sites"]
            and frame["filters"] == target.frame(START)["filters"], "unwind")
    bind(fields)
    _, bad, bad_fields, _ = extract(compile_probe(work, flags, control=True))
    control = negative(image, bad, bad_fields)
    compile_probe(work, flags, test=True)
    return symbol, body, fields, control


def register(row):
    key = "node115-i3922-log-scan-drop-29e8830"
    for w in registry.load()["windows"]:
        if w["target"] == "node115" and w["start"] < END and START < w["end"]:
            require(w["id"] == key and w["source"]["body_sha256"] == row["source_body_sha256"],
                    f"overlap {w['id']}")
    src, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    window = dict(id=key, target="node115", component="evm-rpc", start=START, end=END,
                  label="eth_getLogs inner scan future drop (0x29e8830)",
                  target_body_sha256=row["target_body_sha256"],
                  source=dict(path=src, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
                  source_kind="Rust scan cancellation, unplaced ThinLTO object with locked Tokio and Bytes",
                  boundary_basis="Whole #115 FDE, CFI, LSDA, vtable and three call sites in verify_scan.py",
                  evidence=proof, relocations=dict(path=proof, pointer=["records", 0, "relocations"]))
    registry.upsert_windows([window], shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (src, proof)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, default=Path("work/log-scan-drop"))
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    image, target = readers.Image(), unwind.load_target()
    require(digest(image.data) == digest(target.data) == readers.SHA, "node")
    callers = roots(image)
    if args.rebuild or args.write:
        compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
        symbol, body, fields, control = rebuild(args.work.resolve(), image, target)
        print("Two independent compilations agree. Probe tests and unwind comparison passed.")
    else:
        doc = json.loads(DOC.read_bytes())
        row, = doc["records"]
        compiler, symbol, body, fields = doc["compiler"], row["symbol"], BIN.read_bytes(), row["relocations"]
        c = doc["control"]
        control = negative(image, bytes.fromhex(c["body"]), c["relocations"])
    row = dict(symbol=symbol, **verify(image, target, body, fields))
    inputs = {str(p.relative_to(HERE if p.is_relative_to(HERE) else PACKETS)): digest(p.read_bytes())
              for p in INPUTS}
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target_sha256=readers.SHA,
               compiler=compiler, inputs=inputs, probe_sha256=digest(source().encode()),
               callers=callers, records=[row], control=control)
    data = (json.dumps(doc, sort_keys=True, indent=1) + "\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    print(HERE.name, "node #115", readers.SHA, compiler)
    print(hex(START), hex(END), "bytes", len(body), "raw equal", row["raw_equal_bytes"],
          "non-relocation equal", row["equal_non_relocation_bytes"], "relocations", len(fields))
    print("LSDA rows", len(row["sites"]), "bytes", len(row["lsda"])//2,
          "unique match among", row["equal_length"], "equal-length FDEs")
    print("source", digest(body), "placed", row["placed_sha256"])
    print("Rejected 128-byte bloom at offsets", control["non_relocation_difference_offsets"])
    print("Rejected short extent, wrong opcode, missing field and redirected call.")
    if args.register:
        register(row)


if __name__ == "__main__":
    main()
