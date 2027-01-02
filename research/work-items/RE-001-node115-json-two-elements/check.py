"""Bind two [T; 2] JSON writers to concrete element and reserve targets."""
import csv
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, "tools")
import byte_progress as bp
import unwind_compare_115 as u
from vaults_registry_i3925 import load, upsert_windows

if not (__debug__ and u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
P = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
T = u.load_target()
CASES = {
    0x2f01c60: ("Side", 24, 0x2f16640, 0x2ebe140, 0x2ebe1fa, "jmp"),
    0x2f01e20: ("Scale", 8, 0x2edf980, 0x2ec5650, 0x2ec5705, "call"),
}
RESERVE = 0x2ef3770
OFFSETS = [45, 98, 162, 195, 228]
MASKS = [(off, 4) for off in OFFSETS]


def body(va):
    return T.body(va, T.fdes[va]["end"] - va)


def destination(raw, va, off):
    return va + off + 4 + struct.unpack_from("<i", raw, off)[0]


def verify_amount():
    d = ITEMS/"RE-012-info-amount-chain-115"
    row = json.loads((d/"census.json").read_bytes())["records"][1]
    va = row["start"]
    if not (va == 0x2edf980 and T.slots[0x64e5bd8] == "0x44a61d0"):
        raise AssertionError()
    raw = body(va)
    code = (d/"bodies.bin").read_bytes()[row["source_offset"]:][:len(raw)]
    if not (len(raw) == 227 and bp.digest(code) == row["source_body_sha256"]):
        raise AssertionError()
    fields = row["relocations"]
    if not (len(fields) == 7 and u.same_code(code, [(f["offset"],4) for f in fields], raw)):
        raise AssertionError()
    if not (all(destination(raw, va, f["offset"]) == int(f["dest"],16) for f in fields)):
        raise AssertionError()
    return dict(packet=str(d), source_sha256=bp.digest(code), target_sha256=bp.digest(raw),
                relocations=fields)


def objects(root):
    out = {}
    for file in sorted((root/"target/release/deps").glob("info_outcomes-*info_outcomes*.rcgu.o")):
        data = file.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        o = u.Object(data)
        for names, s, pos, size in o.functions():
            for name in names:
                if size == 238 or "serialize" in name or "do_reserve_and_handle" in name:
                    if not (not pos and size == len(o.section(s))):
                        raise AssertionError()
                    if not (name not in out):
                        raise AssertionError()
                    out[name] = (o, s)
    return out


def helper(defs, name, va):
    obj, sec = defs[name]
    code, raw = obj.section(sec), body(va)
    rels = [(off,4) for off in obj.relocations(sec)]
    same = u.same_code(code, rels, raw)
    if not (same == (va != 0x2edf980)):
        raise AssertionError()
    if same:
        if not (u.cause(obj.frame(sec,0), T.frame(va)) in ("equal","padding")):
            raise AssertionError()
    else:
        if not (len(code) == 258):
            raise AssertionError()
    return dict(symbol=name, start=va, length=len(code), target_length=len(raw),
                code_sha256=bp.digest(code), same_outside_fields=same, offsets=[k for k,_ in rels])


def compare(defs, va):
    role, stride, row, caller, site, op = CASES[va]
    name, obj, s = next_array(defs, role)
    raw, code = body(va), obj.section(s)
    if not (len(code) == len(raw) == 238 and code[63] == stride):
        raise AssertionError()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = list(md.disasm_lite(body(caller), caller))
    if not ([ip for ip, _, m, arg in ops if m == op and arg == hex(va)] == [site]):
        raise AssertionError()
    if not (sum(n for _, n, _, _ in ops) == len(body(caller))):
        raise AssertionError()
    rel = obj.relocations(s)
    if not (sorted(rel) == OFFSETS):
        raise AssertionError()
    bindings = []
    for off in OFFSETS:
        kind, idx, add = rel[off]
        sym = obj.symbol(idx)
        if not ((kind, add) == (4,-4) and code[off-1:off+4] == b"\xe8"+bytes(4)):
            raise AssertionError()
        if off < 100:
            if not (role in sym and "serialize" in sym):
                raise AssertionError()
            dest = row
        else:
            if not ("RawVecInner" in sym and "do_reserve_and_handle" in sym):
                raise AssertionError()
            dest = RESERVE
        bindings.append(dict(offset=off, kind=kind, width=4, addend=add, symbol=sym, symbol_va=dest))
    if not (len({r["symbol"] for r in bindings}) == 2):
        raise AssertionError()
    helpers = [helper(defs, r["symbol"], r["symbol_va"]) for r in (bindings[0], bindings[2])]

    def accepts(data):
        return u.same_code(code, MASKS, data) and all(
            destination(data, va, r["offset"]) == r["symbol_va"] for r in bindings)

    if not (accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b"\0")):
        raise AssertionError()
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    result = bp.compare(code, raw, bindings)
    if not (result["relocation_qualified"] and result["equal_non_relocation_bytes"] == 218):
        raise AssertionError()
    hits = [hex(a) for a,f in T.fdes.items() if f["end"]-a == 238 and u.same_code(code, MASKS, body(a))]
    frame = T.frame(va)
    if not (frame["lsda"] is None and u.cause(obj.frame(s,0), frame) == "equal"):
        raise AssertionError()
    if not (u.cause(obj.frame(s,0), dict(frame, range=237)) == "range"):
        raise AssertionError()
    return code, dict(start=va, end=va+238, role=role, stride=stride, symbol=name, caller=caller,
                      site=site, edge=T.body(site,5).hex(), masked_matches=hits, helpers=helpers,
                      source_body_sha256=bp.digest(code), target_body_sha256=bp.digest(raw),
                      target_hex=raw.hex(), relocations=bindings, comparison=result, unwind=frame)


def next_array(defs, role):
    hit, = [(name, obj, s) for name,(obj,s) in defs.items()
            if "serde_core3ser5impls" in name and "2$u5d$" in name and "9serialize" in name
            and len(obj.section(s)) == 238 and role in obj.symbol(obj.relocations(s)[45][1])]
    return hit


def build(root):
    inputs = {p: bp.digest((root/p).read_bytes()) for p in
              ("Cargo.toml","Cargo.lock","src/main.rs","src/lib.rs")}
    defs = objects(root)
    (a, left), (b, right) = [compare(defs, va) for va in CASES]
    if not ([i for i in range(len(a)) if a[i] != b[i]] == [63]):
        raise AssertionError()
    if not (not u.same_code(a, MASKS, body(right["start"]))):
        raise AssertionError()
    if not (not u.same_code(b, MASKS, body(left["start"]))):
        raise AssertionError()
    left["source_offset"], right["source_offset"] = 0, len(a)
    return a+b, dict(inputs=inputs, records=[left,right])


def register(code, doc, report):
    if not (P.parent == ITEMS):
        raise AssertionError()
    ev, src = str(P/"comparison.json"), str(P/"bodies.bin")
    registry = load()["windows"]
    windows = []
    for i, r in enumerate(doc["records"]):
        va = r["start"]
        key = f"node115-json-array-two-{va:x}"
        if not (all(w["id"] == key for w in registry if w["target"] == "node115"
                   and w["start"] < r["end"] and w["end"] > va)):
            raise AssertionError()
        windows.append(dict(id=key, target="node115", start=va, end=r["end"], component="info-api",
            dependency="vendored-crates", label=f"serde_core Serialize for [T; 2], JSON {r['role']} layout",
            boundary_basis="Full FDE and serde_core STT_FUNC, map entry edge, element targets and equal unwind",
            source_kind="Rust 1.95.0 serde_core 1.0.228 ThinLTO", evidence=ev,
            source=dict(path=src, offset=r["source_offset"], length=238, encoding="binary", body_sha256=r["source_body_sha256"]),
            target_body_sha256=r["target_body_sha256"],
            relocations=dict(path=ev, pointer=["records",i,"relocations"])))
    upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-06.json",
                   evidence={src:bp.digest(code),ev:bp.digest(report)})


if __name__ == "__main__":
    if not (sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    a, b = map(Path, sys.argv[1:3])
    if not (a.resolve() != b.resolve()):
        raise AssertionError()
    code, doc = build(a)
    if not ((code, doc) == build(b)):
        raise AssertionError()
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = [r for r in csv.reader(f, delimiter="\t") if r[0] in {hex(i) for i in CASES}]
    for va, r in zip(CASES, ledger, strict=True):
        if not (r[:4] == [hex(va),hex(va+238),"238",""] and not r[-1]):
            raise AssertionError()
    doc.update(target_sha256=u.SHA256, amount=verify_amount())
    report = (json.dumps(doc, indent=1, default=bytes.hex)+"\n").encode()
    print("Linux x86-64 #115",u.SHA256)
    for path, blob in [(P/"bodies.bin", code), (P/"comparison.json", report)]:
        if "--write" in sys.argv:
            path.write_bytes(blob)
        if not (path.read_bytes() == blob):
            raise AssertionError()
        print(path.name, bp.digest(blob))
    for r in doc["records"]:
        print(hex(r["start"]), r["comparison"]["raw_equal_bytes"], "/238 raw, 218/218 stable, equal unwind",
              "masked hits", *r["masked_matches"])
    print("Two builds, swapped arrays rejected at +63, 476 low-bit controls, +/-1 lengths, shorter FDEs")
    print("Scale helper 258 vs 227, separate 227-byte amount witness checked with seven bindings")
    if "--register" in sys.argv:
        register(code, doc, report)
