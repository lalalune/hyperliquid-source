"""Hardfork mismatch formatting for #115."""
import csv
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT / "research/work-items"
sys.path[:0] = [str(ROOT/"tools"), str(ITEMS/"RE-002-node115-json-l1map-pair-seq")]
from byte_progress import compare
from compare import Target, SHA, require
import unwind_compare_115 as unwind

WINDOW_PREFIX = "node115-hardfork-pair-display-"
PAIR = 0x4d9be30
ROUND = 0x457cee0
NUMBER = 0x64e0a98
NESTED = 0x64e87e0
WRITE = 0x64df6f0
PARENT = 0x5aa86a0


def sha(data):
    return sha256(data).hexdigest()


def rel32(code, base, q):
    if q < 0 or q + 4 > len(code):
        raise ValueError("rel32 out of range")
    return base+q+4+struct.unpack_from("<i", code, q)[0]


def literal(o, idx):
    _, _, sc, v, n = o.syms[idx]
    return o.section(sc)[v:v+n]


def analyze(data):
    t = Target()
    im = unwind.Image(t.b, unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        row, = (r for r in csv.reader(f, delimiter="\t") if r[0] == hex(PAIR))
    require(row[1:4] == ["0x4d9be7b", "75", ""] and not row[-1], "residual")
    slots = {NUMBER: 0x1689420, WRITE: 0x1680500, NESTED: ROUND}
    for slot, addr in slots.items():
        require(t.rela[slot] == (8, 0, addr) and addr in t.fde, "GOT")
    rows = {}
    for base, unit, desc, expected in [
        (ROUND, "round", "round..Round", {12: NUMBER, 31: 0x43b857, 42: WRITE}),
        (PAIR, "pair", "$RF$pair..Hardfork", {19: NUMBER, 36: NESTED, 55: 0x438f75, 66: WRITE}),
    ]:
        obj = unwind.Object(data[unit])
        (names, sc, off, n), = [r for r in obj.functions() if desc in r[0][0]]
        name = names[0]
        require("Display" in name and off == 0 and t.fde[base] == base+n, "Display extent")
        code, spans = obj.body(sc, off, n)
        require(spans == tuple((q, 4) for q in expected), "relocation fields")
        raw = t.read(base, n)
        masks, links = [], []
        for q, dest in expected.items():
            k, ix, add = obj.relocations(sc)[q]
            sym = obj.text(obj.syms[ix][0])
            require(rel32(raw, base, q) == dest and add == -4, "operand")
            link = dict(destination=hex(dest), symbol=sym, operand=raw[q:q+4].hex())
            if dest in slots:
                require(k == 9, "GOTPCREL")
                if dest == NESTED:
                    require(sym == rows[ROUND]["symbol"], "nested formatter")
                else:
                    require(("3impyNtB9_7Display3fmt" if dest == NUMBER else "4core3fmt5write") in sym,
                            "sysroot symbol")
                link["target"] = hex(slots[dest])
            else:
                fmt = literal(obj, ix)
                require(k == 2 and len(fmt) == (2 if base == ROUND else 10) and
                        t.read(dest, len(fmt)) == fmt, "PC32 template")
                link["literal"] = fmt.hex()
            links.append(link)
            masks.append(dict(offset=q, width=4, kind=k, addend=add))
        metrics = compare(code, raw, masks)
        require(metrics["relocation_qualified"], "stable bytes")
        for i in range(n):
            bad = bytearray(raw)
            bad[i] ^= 1
            passes = compare(code, bad, masks)["relocation_qualified"]
            q = next((x for x in expected if x <= i < x+4), None)
            if q is None:
                require(not passes, "instruction control")
            else:
                require(passes and rel32(bad, base, q) != expected[q], "field control")
        f, g = obj.frame(sc, off), im.frame(base)
        require(unwind.cause(f, g) == "equal" and g["lsda"] is None, "CFI")
        require(unwind.cause(dict(f, range=n-1), g) == "range", "extent control")
        rows[base] = dict(start=base, end=base+n, symbol=name, target_hex=raw.hex(), source_hex=code.hex(),
                          target_body_sha256=sha(raw), source_body_sha256=sha(code), comparison=metrics,
                          links=links, relocations=masks, cfa=f["cfa"].hex(), cie=f["cie"].hex())
        print(hex(base), n, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"], "stable")

    # Inspect only the mismatch arm in the parent, from the dispatch through return.
    require(t.fde[PARENT] == PARENT+2465, "parent boundary")
    caller = t.read(PARENT, 105)
    require(caller[:10] == bytes.fromhex("4883ec480fb607488d0d") and
            caller[14:23] == bytes.fromhex("486304814801c8ffe0"), "tag switch")
    table = rel32(caller, PARENT, 10)
    require(table == 0x939df0 and table+struct.unpack("<i", t.read(table, 4))[0] == PARENT+23, "tag zero")
    require(caller[23:53] == bytes.fromhex(
        "488d47084883c718488944240848893c24488d4424084889442410488d05"), "pair addresses")
    require(rel32(caller, PARENT, 53) == PAIR and caller[57:85] == bytes.fromhex(
        "48894424184889e148894c24204889442428488b3e488b7608488d15"), "shared Display")
    require(caller[89:96] == bytes.fromhex("488d4c2410ff15") and rel32(caller, PARENT, 96) == WRITE
            and caller[100:] == bytes.fromhex("4883c448c3"), "write call")
    (_, s, _, _), = [r for r in obj.functions() if "mismatch" in r[0][0]]
    kind, idx, addend = obj.relocations(s)[61]
    text = literal(obj, idx)
    addr = rel32(caller, PARENT, 85)
    require((kind, addend) == (2, -4) and addr == 0x44eae1 and len(text) == 42 and
            t.read(addr, 42) == text and b"Hardfork mismatch" in text, "mismatch template")
    require(obj.text(obj.syms[obj.relocations(s)[27][1]][0]) == rows[PAIR]["symbol"], "source edge")
    require(rows[ROUND]["links"][0]["symbol"] == rows[PAIR]["links"][0]["symbol"], "u64 Display")
    print("tag zero", hex(PARENT+23), hex(addr), text.hex())
    return bytes.fromhex(rows[PAIR]["source_hex"]), dict(target_sha256=SHA,
        objects={k: sha(v) for k, v in data.items()}, records=[dict(rows[PAIR], source_offset=0)],
        supporting=rows[ROUND], parent=dict(start=hex(PARENT), end=hex(t.fde[PARENT]),
            prefix=caller.hex(), table=hex(table), entry=t.read(table, 4).hex(), template=text.hex()))


def build_delta(records, bodies_sha, census_sha):
    path = "research/work-items/" + HERE.name + "/"
    ev, src = path+"census.json", path+"bodies.bin"
    r, = records
    require(r["start"] == PAIR and r["end"] == PAIR+75 and r["comparison"]["relocation_qualified"], "pair")
    w = dict(id=WINDOW_PREFIX+"4d9be30", component="consensus", target="node115",
        start=PAIR, end=PAIR+75, label="Hardfork mismatch pair reference Display (0x4d9be30)",
        target_body_sha256=r["target_body_sha256"], evidence=ev,
        source=dict(path=src, encoding="binary", offset=0, length=75, body_sha256=bodies_sha),
        source_kind="rustc 1.95.0 two-word Hardfork Display reconstruction with external round formatter",
        boundary_basis="Complete FDE, STT_FUNC and CFI, tag-zero caller and nested formatter",
        relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={ev: census_sha, src: bodies_sha})


if __name__ == "__main__":
    first, second = map(Path, sys.argv[1:3])
    data = {}
    for unit in ("round", "pair"):
        p, q = first/(unit+".o"), second/(unit+".o")
        data[unit] = p.read_bytes()
        require(not p.samefile(q) and data[unit] == q.read_bytes(), "duplicate build")
        print("node115", SHA, unit, sha(data[unit]))
    body, doc = analyze(data)
    for name, payload in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        path = HERE/name
        if sys.argv[3:] == ["--write"]:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name)
        print(sha(payload), name)
