"""RE-001 #3929. Static result cleanup comparisons, Linux x86-64 node #115."""
import csv
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT / "research/work-items"
sys.path[:0] = [str(ROOT/"tools"), str(ITEMS/"RE-002-node115-json-l1map-pair-seq")]
from byte_progress import compare
from compare import Target, SHA, demangle, require
import unwind_compare_115 as unwind

WINDOW_PREFIX = "node115-json-row-result-drops-"
FREE, PANIC, RESUME, IO = 0x64df4a0, 0x64df4c0, 0x63f0a50, 0x3f38b20
GOT = {FREE: 0x635de30, PANIC: 0x1680cab}
TREE40, TREE48 = 0x39077c0, 0x3904b80
DELAY, TX = 0x3d8e910, 0x3d85960
RING, ITER = 0x458c6e0, 0x393a200
SYMBOLS = {FREE: "_rjem_sdallocx", PANIC: "panic_in_cleanup", RESUME: "_Unwind_Resume",
           IO: "drop_in_place::<std::io::error::Error>", TX: "drop_in_place::<alt_evm_decode::node::TransactionSigned>",
           DELAY: "Action as core::ops::drop::Drop>::drop", TREE40: "[u64; 4]>>::dying_next",
           TREE48: "[u64; 5]>>::dying_next", RING: "vec_deque::VecDeque", ITER: "btree::map::IntoIter"}
# Build, Result success type, ordered destinations. The error is the vendored serde_json type.
ROWS = {
    0x3f25470: ("maps16", "maps::Row<3, 4>", [FREE, TREE40, IO, FREE, FREE, RESUME]),
    0x3f25630: ("vdelayed", "alloc::vec::Vec<vector::DelayedAction>", [FREE, DELAY, IO, FREE, DELAY, FREE, RESUME, PANIC]),
    0x3f25c50: ("maps16", "maps::Tracker", [FREE, IO, FREE, TREE48, FREE, RESUME]),
    0x3f297d0: ("maps16", "maps::Tracker", [FREE, IO, FREE, TREE48, FREE, RESUME]),
    0x3f2c9e0: ("vmempool", "alloc::vec::Vec<(alt_evm_decode::state::Time, alt_evm_decode::node::TransactionSigned)>",
                [FREE, TX, IO, FREE, TX, FREE, RESUME, PANIC]),
    0x3f2ff10: ("maps16", "alloc::vec::Vec<core::option::Option<maps::Details>>", [FREE, FREE, IO, FREE, FREE, RESUME]),
    0x3f32560: ("vmempool", "(alt_evm_primitives::Address, alloc::vec::Vec<(alt_evm_decode::state::Time, alt_evm_decode::node::TransactionSigned)>)",
                [FREE, TX, IO, FREE, TX, FREE, RESUME, PANIC]),
    0x3f32660: ("maps16", "maps::Row<3, 5>", [FREE, TREE48, IO, FREE, FREE, RESUME]),
    0x3f367a0: ("maps2", "maps::Large", [FREE, RING, IO, FREE, ITER, FREE, RESUME]),
    0x3f37010: ("maps16", "maps::Row<2, 5>", [FREE, TREE48, IO, FREE, FREE, RESUME]),
}
# Each caller must also reach the common end-of-sequence and I/O paths.
CALLERS = {
    0x3f25470: [(0x3f55a50, 0x4093ea0, 2)],
    0x3f25630: [(0x3fbe210, DELAY, 2)],
    0x3f25c50: [(0x4029300, 0x40d4800, 4)],
    0x3f297d0: [(0x40d4800, TREE48, 4)],
    0x3f2c9e0: [(0x3fc6850, TX, 2)],
    0x3f2ff10: [(0x3fc1750, 0x38a5f50, 2), (0x3fcca40, 0x38a1f30, 2)],
    0x3f32560: [(0x3f52b80, 0x3fc6850, 2)],
    0x3f32660: [(0x3f56be0, 0x392d290, 2)],
    0x3f367a0: [(0x3f73bf0, RING, 2)],
    0x3f37010: [(0x3f77440, 0x392d290, 2)],
}


def sha(b):
    return sha256(b).hexdigest()


def dest(raw, base, q):
    return base + q + 4 + struct.unpack_from("<i", raw, q)[0]


def load(first, second, unit):
    stem = "maps" if unit.startswith("maps") else "vector"
    pattern = stem+"."+stem+".*.rcgu.o"
    paths = sorted((first/unit).glob(pattern))
    require(len(paths) == {"maps16": 10, "maps2": 2}.get(unit, 16), "CGU count")
    symbols = {}
    for p in paths:
        other = second/unit/p.name
        data = p.read_bytes()
        require(not p.samefile(other) and data == other.read_bytes(), "duplicate build "+p.name)
        o = unwind.Object(data)
        for names, sc, off, n in o.functions():
            for sym in names:
                if sym in symbols:
                    symbols[sym] = None
                    continue
                symbols[sym] = o, sc, off, n
    return symbols


def select(symbols, ty):
    wanted = "core::ptr::drop_in_place::<core::result::Result<"+ty+", serde_json::error::Error>>"
    names = demangle([s for s in symbols if "6result6Result" in s and "13drop_in_place" in s])
    match, = [s for s in names if names[s] == wanted]
    return match, symbols[match]


def xrefs(t, a):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    parents = []
    for parent, witness, count in CALLERS[a]:
        raw = t.read(parent, t.fde[parent]-parent)
        links = {}
        for pc, size, op, args in md.disasm_lite(raw, parent):
            if op == "call" and size == 5 and args.startswith("0x"):
                links.setdefault(int(args, 16), []).append(pc)
        require(len(links[a]) == count and all(d in links for d in (IO, witness, 0x3ef3560)), "caller")
        parents.append(dict(start=parent, end=t.fde[parent], sha256=sha(raw), sites=links[a],
                            evidence={hex(d): links[d] for d in (IO, witness, 0x3ef3560)}))
    return parents


def check_row(t, image, ledger, symbols, a):
    unit, ty, targets = ROWS[a]
    name, (o, sc, off, n) = select(symbols, ty)
    f, g = o.frame(sc, off), image.frame(a)
    require(ledger[hex(a)] == [hex(a+n), str(n), hex(g["lsda_va"]), ""] and
            t.fde[a] == a+n and off == 0 and len(o.section(sc)) == n, "whole extent")
    require(unwind.cause(f, g) == "equal" and f["lsda"] and f["personality"] == "rust_eh_personality", "unwind")
    require(unwind.cause(dict(f, range=n-1), g) == "range" and
            unwind.cause(dict(f, lsda=bytes(len(f["lsda"]))), g) != "equal", "unwind controls")
    code, fields = o.body(sc, off, n)
    raw = t.read(a, n)
    masks, links = [], []
    for (q, width), target in zip(fields, targets, strict=True):
        kind, index, add = o.relocations(sc)[q]
        sym = o.symbol(index)
        label = demangle([sym])[sym]
        require(SYMBOLS[target] in label, label)
        require(width == 4 and kind == (9 if target in GOT else 4) and add == -4 and
                code[q:q+4] == bytes(4) and dest(raw, a, q) == target, "operand")
        masks.append(dict(offset=q, width=width, kind=kind, addend=add))
        link = dict(symbol=sym, name=label, destination=hex(target), operand=raw[q:q+4].hex())
        if target in GOT:
            require(t.rela[target] == (8, 0, GOT[target]) and GOT[target] in t.fde, "GOT")
            link["resolved"] = hex(GOT[target])
        elif target != RESUME:
            h, hsc, pos, size = symbols[sym]
            native = t.read(target, t.fde[target]-target)
            src, spans = h.body(hsc, pos, size)
            equal = size == len(native) and unwind.same_code(src, spans, native)
            link["helper"] = dict(compiled=size, target=len(native), stable_equal=equal,
                                  source_sha256=sha(src), target_sha256=sha(native))
        links.append(link)
    stats = compare(code, raw, masks)
    require(stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == n-4*len(fields), "stable")
    require(not compare(code, t.read(a+1, n), masks)["relocation_qualified"], "shift control")
    for i in range(n):
        bad = bytearray(raw)
        bad[i] ^= 1
        good = compare(code, bad, masks)["relocation_qualified"]
        q = next((q for q, w in fields if q <= i < q+w), None)
        require((not good if q is None else good and dest(bad, a, q) != dest(raw, a, q)), "bit control")
    parents = xrefs(t, a)
    print(hex(a), n, stats["raw_equal_bytes"], "raw", stats["equal_non_relocation_bytes"], "stable",
          len(fields), "fields", "calls", *(hex(s) for p in parents for s in p["sites"]), flush=True)
    return code, dict(start=a, end=a+n, unit=unit, layout=ty, symbol=name, object_sha256=sha(o.data),
                      target_body_sha256=sha(raw), target_hex=raw.hex(), source_body_sha256=sha(code),
                      relocations=masks, links=links, callers=parents, comparison=stats,
                      frame={k: v.hex() if isinstance(v, bytes) else v for k, v in g.items()})


def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/" + HERE.name + "/"
    ev, src = prefix+"census.json", prefix+"bodies.bin"
    windows = []
    for i, (a, r) in enumerate(zip(ROWS, records, strict=True)):
        require(a == r["start"] and r["comparison"]["relocation_qualified"], "record")
        windows.append(dict(
            id=WINDOW_PREFIX+format(a, "x"), component="foundation", dependency="rust-core", target="node115",
            start=a, end=r["end"], label=f"core drop_in_place<Result<{r['layout']}, serde_json::Error>> (layout model, {a:#x})",
            target_body_sha256=r["target_body_sha256"], evidence=ev,
            source=dict(path=src, encoding="binary", offset=r["source_offset"], length=r["end"]-a,
                        body_sha256=r["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO core drop glue with representative payloads",
            boundary_basis="Entire ELF FDE and compiled STT_FUNC, matching CFI and LSDA, JSON reader call sites",
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={ev: census_sha, src: bodies_sha})


def main(first, second, write):
    t = Target()
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    print("RE-001 #3929 node115", SHA, flush=True)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {a: [b, n, lsda, owner] for a, b, n, lsda, _, owner in csv.reader(f, delimiter="\t")}
    builds = {unit: load(first, second, unit) for unit in sorted({v[0] for v in ROWS.values()})}
    records, offsets, blob = [], {}, b""
    for a, (unit, ty, _) in ROWS.items():
        code, r = check_row(t, image, ledger, builds[unit], a)
        if code not in offsets:
            offsets[code] = len(blob)
            blob += code
        records.append(dict(**r, source_offset=offsets[code]))
    controls = []
    for a, ty, unit in [(0x3f36c40, "maps::Small", "maps2"), (0x3f367a0, "maps::Large", "maps16")]:
        sym, (o, sc, off, n) = select(builds[unit], ty)
        body, _ = o.body(sc, off, n)
        target = t.read(a, t.fde[a]-a)
        require(n != len(target), "size control")
        controls.append(dict(start=a, target_size=len(target), source_size=n, symbol=sym, unit=unit,
                             source_hex=body.hex(), target_hex=target.hex()))
        print("extent mismatch", hex(a), unit, n, "vs", len(target), flush=True)
    # Same stride and inner drop, but the vector alone has no address prefix.
    a = 0x3f32560
    sym, (o, sc, off, n) = select(builds["vmempool"], ROWS[0x3f2c9e0][1])
    wrong, spans = o.body(sc, off, n)
    target = t.read(a, n)
    require(n == t.fde[a]-a and not unwind.same_code(wrong, spans, target), "address prefix control")
    controls.append(dict(start=a, unit="vmempool", symbol=sym, source_hex=wrong.hex(), target_hex=target.hex()))
    print("equal-size vector without address prefix rejected at", hex(a), flush=True)
    stats = dict(windows=len(records), bodies=len(offsets), source_bytes=len(blob),
                 target_bytes=sum(r["end"]-r["start"] for r in records),
                 raw=sum(r["comparison"]["raw_equal_bytes"] for r in records),
                 stable=sum(r["comparison"]["equal_non_relocation_bytes"] for r in records),
                 fields=sum(len(r["links"]) for r in records))
    print(stats, flush=True)
    print("duplicate CGUs, CFI, LSDA, caller and operand checks passed, shifts and one-bit mutations rejected", flush=True)
    doc = dict(target_sha256=SHA, summary=stats, records=records, controls=controls)
    for path, data in [(HERE/"bodies.bin", blob), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
        print(sha(data), path.name, flush=True)


if __name__ == "__main__":
    require(sys.argv[3:] in ([], ["--write"]), "usage: census.py FIRST SECOND [--write]")
    main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:] == ["--write"])
