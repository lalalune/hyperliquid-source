"""RE-001 #3929. Check the reference Debug method in the User key vtable."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-user-map-key-debug-"
sys.path[:0] = [str(ROOT/"tools"), str(ROOT/"research/work-items/RE-002-node115-json-l1map-pair-seq")]
from compare import Target, SHA, require
from byte_progress import compare
import unwind_compare_115 as unwind

A, TABLE, TEMPLATE = 0x24a77e0, 0x6433260, 0x438f6b
TEXT = b"\x05User(\xc0\x01)\0"
ADDRESS, WRITE = 0x64e0ae0, 0x64df6f0
TARGETS = {ADDRESS: 0x150d0c0, WRITE: 0x1680500}


def sha(b):
    return sha256(b).hexdigest()


def dest(b, i):
    return A+i+4+struct.unpack_from("<i", b, i)[0]


def observe(t):
    require(t.fde[A] == A+74 and t.read(TEMPLATE, len(TEXT)) == TEXT, "FDE/template")
    slots = [a for a, r in t.rela.items() if r == (8, 0, A)]
    require(slots == [TABLE+24] and t.read(TABLE, 24) == struct.pack("<QQQ", 0, 8, 8)
            and TABLE not in t.rela, "table")
    require(t.fde[0x2e36d80] == 0x2e36f87, "map extent")
    refs = []
    for pc, prefix, to in [(0x2e36e71, "488d1d", TABLE), (0x2e36e78, "4c8d35", TABLE+32),
                           (0x2e36e8c, "488b2d", 0x64e1ec0)]:
        b = t.read(pc, 7)
        require(b[:3].hex() == prefix and pc+7+struct.unpack_from("<i", b, 3)[0] == to, "map reference")
        refs.append(dict(pc=pc, raw=b.hex(), destination=to))
    require(t.rela[TABLE+56] == (8, 0, 0x27725c0) and t.rela[0x64e1ec0] == (8, 0, 0x167e3c0), "map")
    rows = json.loads((ROOT/"research/byte-windows/dep-rust-core-01.json").read_bytes())["windows"]
    helpers = []
    for slot, addr in TARGETS.items():
        require(t.rela[slot] == (8, 0, addr), "helper slot")
        row, = [r for r in rows if r["start"] == addr]
        src, ref = row["source"], row["relocations"]
        n = t.fde[addr]-addr
        code = (ROOT/src["path"]).read_bytes()[src["offset"]:][:n]
        masks = []
        if ref:
            masks = json.loads((ROOT/ref["path"]).read_bytes())
            for key in ref["pointer"]:
                masks = masks[key]
        stats = compare(code, t.read(addr, n), masks)
        require(row["end"] == addr+n and sha(code) == src["body_sha256"]
                and stats["relocation_qualified"], "helper comparison")
        helpers.append(dict(slot=slot, destination=addr, source=src, masks=masks, comparison=stats))
    return dict(table=TABLE, relative=slots, map_refs=refs, template=TEXT.hex(), helpers=helpers)


def analyze(path, t, image, level):
    obj = unwind.Object((path/f"key{level}.o").read_bytes())
    (names, sc, off, n), = [r for r in obj.functions() if "core..fmt..Debug" in r[0][0]]
    require("$RF$T" in names[0] and (off, n) == (0, 74), "reference Debug")
    code, spans = obj.body(sc, off, n)
    first = 37 if level == 2 else 44
    require(spans == ((first, 4), (56, 4), (65, 4)), "relocations")
    raw = t.read(A, 74)
    masks, bindings = [], []
    for pos, to, token in [(first, ADDRESS, "address..Address$u20$as$u20$core..fmt..Display"),
                           (56, TEMPLATE, ".Lanon"), (65, WRITE, "core3fmt5write")]:
        kind, idx, addend = obj.relocations(sc)[pos]
        symbol = obj.symbol(idx)
        require(token in symbol and (kind, addend) == (2 if to == TEMPLATE else 9, -4), "symbol")
        if to == TEMPLATE:
            _, _, section, start, size = obj.syms[idx]
            require(obj.section(section)[start:start+size] == TEXT, "compiler template")
        if level == 2:
            require(dest(raw, pos) == to, "target displacement")
            bindings.append(dict(symbol=symbol, destination=to))
        masks.append(dict(offset=pos, width=4, kind=kind, addend=addend))
    metrics = compare(code, raw, masks)
    require(metrics["relocation_qualified"] == (level == 2), "optimization control")
    if level == 2:
        for i in range(n):
            bad = bytearray(raw)
            bad[i] ^= 1
            q = next((x for x, width in spans if x <= i < x+width), None)
            accepted = compare(code, bad, masks)["relocation_qualified"]
            require((not accepted) if q is None else (accepted and dest(bad, q) != dest(raw, q)), "mutation")
        table, = [i for i in range(len(obj.sh)) if obj.section_name(i).startswith(".data.rel.ro.")]
        require(obj.section(table) == struct.pack("<QQQQ", 0, 8, 8, 0), "object vtable")
        (at, (kind, idx, addend)), = obj.relocations(table).items()
        require((at, kind, addend) == (24, 1, 0) and obj.syms[idx][2:4] == (sc, 0), "object slot")
    f, g = obj.frame(sc, 0), image.frame(A)
    require(unwind.cause(f, g) == "equal" and g["lsda"] is None
            and unwind.cause(dict(f, range=n+1), g) == "range", "unwind")
    return dict(start=A, end=A+n, source_offset=0 if level == 2 else None, symbol=names[0],
                source_body_sha256=sha(code), target_body_sha256=sha(raw), compiler_hex=code.hex(),
                target_hex=raw.hex(), comparison=metrics, bindings=bindings, relocations=masks,
                cie=g["cie"].hex(), cfa=g["cfa"].hex(), opt_level=level)


def build_delta(records, bodies_sha, census_sha):
    r, = records
    src = (HERE/"bodies.bin").relative_to(ROOT).as_posix()
    ev = (HERE/"census.json").relative_to(ROOT).as_posix()
    require(r["start"] == A and r["comparison"]["relocation_qualified"], "registration")
    if not r["target_body_sha256"]: raise ValueError("empty target body sha")
    w = dict(id=WINDOW_PREFIX+"24a77e0", target="node115", component="foundation",
             dependency="rust-core", source_kind="Rust reference formatter probe",
             label="core::fmt::Debug for &&User, 20-byte address layout (0x24a77e0)",
             boundary_basis="Whole FDE, STT_FUNC, CFI and map key vtable at 0x6433260",
             start=A, end=A+74, target_body_sha256=r["target_body_sha256"], evidence=ev,
             source=dict(path=src, encoding="binary", offset=0, length=74, body_sha256=bodies_sha),
             relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={src: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("first", type=Path)
    ap.add_argument("second", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    require(not args.first.samefile(args.second), "different builds")
    t = Target()
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    evidence = observe(t)
    rows = [analyze(args.first, t, image, i) for i in (2, 3)]
    require(rows == [analyze(args.second, t, image, i) for i in (2, 3)], "two builds")
    doc = dict(target_sha256=SHA, records=rows[:1], control=rows[1], **evidence)
    print("node115", SHA, hex(A), "two builds identical")
    for r in rows:
        print(r["opt_level"], r["compiler_hex"], r["target_hex"], r["comparison"])
    for name, data in [("bodies.bin", bytes.fromhex(rows[0]["compiler_hex"])),
                       ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, sha(data))
