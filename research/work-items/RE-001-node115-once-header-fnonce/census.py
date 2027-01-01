"""#115 core FnOnce vtable shim for the once_cell header callback."""
import csv
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
WINDOW_PREFIX = "node115-once-header-fnonce-"
sys.path[:0] = [str(ROOT/"tools"), str(ITEMS/"RE-002-node115-json-l1map-pair-seq")]
import unwind_compare_115 as unwind
from compare import Target, SHA, require
from byte_progress import compare

INIT, SHIM, CLOSURE = 0x43ccd70, 0x4354360, 0x43ccdc0
TABLE = 0x6487df8
WAIT, HASH = 0x64e2260, 0x64df880


def sha(data):
    return sha256(data).hexdigest()


def object_bytes(build):
    candidates = []
    for path in (build/"release/deps").glob("*.hlevm-*.rcgu.o"):
        data = path.read_bytes()
        obj = unwind.Object(data)
        if any("OnceCell" in name and "10initialize17" in name
               for names, _, _, _ in obj.functions() for name in names):
            if data not in candidates:
                candidates.append(data)
    hit, = candidates
    return hit


def dispatch(t, first, second, symbol):
    def load(path):
        found = []
        for f in (path/"release/deps").glob("*.once_cell-*.rcgu.o"):
            obj = unwind.Object(f.read_bytes())
            for names, sc, off, size in obj.functions():
                if symbol in names:
                    code, _ = obj.body(sc, off, size)
                    k, idx, add = obj.relocations(sc)[65]
                    table = obj.syms[idx][2]
                    entries = obj.relocations(table)
                    require((k, add) == (2, -4) and set(entries) == {0, 4, 8, 12}, "state table")
                    dests = []
                    for i, (kind, index, a) in sorted(entries.items()):
                        require(kind == 2 and obj.syms[index][2] == sc, "case target")
                        dests.append(obj.syms[index][3] + a - i)
                    found.append((code, dests))
        hit, = found
        return hit
    code, dests = load(first)
    base = 0x5baafe0
    require((code, dests) == load(second) and t.fde[base] == base+len(code), "wait object")
    table = base+69+struct.unpack("<i", t.read(base+65, 4))[0]
    require(table == 0x93f738 and base+dests[0] == 0x5bab033, "empty arm")
    require([table+d-base for d in struct.unpack("<4i", t.read(table, 16))] == dests, "arms")
    # Only the specified instruction spans, excluding the TLS relaxation and table operand.
    spans = [(14, 30), (46, 65), (69, 153)]
    for l, h in spans:
        require(t.read(base+l, h-l) == code[l:h], "callback dispatch")
    require(code[132:140] == bytes.fromhex("488b442450ff5020"), "slot +32")
    return dict(start=hex(base), table=hex(table), arms=[hex(base+d) for d in dests],
                spans={hex(base+l): code[l:h].hex() for l, h in spans})


def analyze(data, first, second):
    t = Target()
    im = unwind.Image(t.b, unwind.TARGET_NAMES)
    obj = unwind.Object(data)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        row, = (r for r in csv.reader(f, delimiter="\t") if r[0] == hex(SHIM))
    require(row[1:4] == ["0x435439e", "62", ""] and not row[-1], "residual")
    call = t.read(0x43058d7, 5)
    require(0x43058d7 < t.fde[0x4305850] and call[0] == 0xe8 and
            0x43058dc + struct.unpack_from("<i", call, 1)[0] == INIT, "caller")
    require(t.read(0x4305857, 7) == bytes.fromhex("488b8700030000") and
            t.read(0x43058c4, 7) == bytes.fromhex("488d8700030000"), "cache offset")
    require(t.rela[WAIT] == (8, 0, 0x5baafe0) and t.rela[HASH] == (8, 0, 0x1426dc0), "imports")
    require([a for a, v in t.rela.items() if v == (8, 0, SHIM)] == [TABLE+24], "shim references")
    symbols = {name: (sc, off, n) for names, sc, off, n in obj.functions() for name in names}
    init, = [s for s in symbols if "OnceCell" in s and "10initialize17" in s]
    sec = symbols[init][0]
    k, idx, add = obj.relocations(sec)[51]
    _, _, table_sc, pos, _ = obj.syms[idx]
    require((k, add, pos) == (2, -4, 0), "table reference")
    table = obj.section(table_sc)
    require(table == t.read(TABLE, 40) == struct.pack("<5Q", 0, 24, 8, 0, 0), "descriptor bytes")
    methods = obj.relocations(table_sc)
    require(set(methods) == {24, 32} and not any(TABLE+i in t.rela for i in (0, 8, 16)), "descriptor")
    names = {INIT: init}
    for q, a, token in ((24, SHIM, "FnOnce40call_once"), (32, CLOSURE, "10initialize28")):
        k, idx, add = methods[q]
        name = obj.text(obj.syms[idx][0])
        require((k, add) == (1, 0) and token in name and t.rela[TABLE+q] == (8, 0, a), "method")
        require(t.rela[TABLE+56-q][2] != a, "slot swap control")
        names[a] = name
    require("vtable.shim" in names[SHIM] and "closure" in names[CLOSURE], "roles")
    rows = {}
    for a, name in names.items():
        sc, off, n = symbols[name]
        require(n == t.fde[a]-a and not off, "complete method")
        raw = t.read(a, n)
        code, spans = obj.body(sc, off, n)
        require(spans == {INIT: ((51, 4), (62, 4)), SHIM: ((27, 4),),
                          CLOSURE: ((26, 4),)}[a], "field boundaries")
        masks, links = [], []
        for q, w in spans:
            k, idx, add = obj.relocations(sc)[q]
            symbol = obj.text(obj.syms[idx][0])
            dest = (TABLE if q == 51 else WAIT) if a == INIT else HASH
            token = {TABLE: "anon.", WAIT: "initialize_or_wait", HASH: "Header9hash_slow"}[dest]
            require(k == (2 if dest == TABLE else 9) and add == -4 and token in symbol, "symbol")
            require(a+q+4+struct.unpack_from("<i", raw, q)[0] == dest, "destination")
            links.append(dict(symbol=symbol, destination=hex(dest), operand=raw[q:q+w].hex()))
            masks.append(dict(offset=q, width=w, kind=k, addend=add))
        metrics = compare(code, raw, masks)
        require(metrics["relocation_qualified"], "bytes")
        for i in range(n):
            bad = bytearray(raw)
            bad[i] ^= 1
            qualifies = compare(code, bad, masks)["relocation_qualified"]
            j = next((j for j, (q, w) in enumerate(spans) if q <= i < q+w), None)
            if j is None:
                require(not qualifies, "stable control")
            else:
                q = spans[j][0]
                require(qualifies and a+q+4+struct.unpack_from("<i", bad, q)[0] !=
                        int(links[j]["destination"], 16), "redirect control")
        f, target = obj.frame(sc, off), im.frame(a)
        require(unwind.cause(f, target) == "equal" and target["lsda"] is None, "unwind")
        require(unwind.cause(dict(f, range=n-1), target) == "range", "extent control")
        rows[a] = dict(start=a, end=a+n, symbol=name, target_hex=raw.hex(), source_hex=code.hex(),
                       source_body_sha256=sha(code), target_body_sha256=sha(raw), links=links,
                       cfa=f["cfa"].hex(), cie=f["cie"].hex(), comparison=metrics, relocations=masks)
        print(hex(a), n, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"], "stable")
    require(rows[SHIM]["links"][0]["symbol"] == rows[CLOSURE]["links"][0]["symbol"], "same helper")
    route = dispatch(t, first, second, rows[INIT]["links"][1]["symbol"])
    row = rows.pop(SHIM)
    row["source_offset"] = 0
    return bytes.fromhex(row["source_hex"]), dict(target_sha256=SHA, object_sha256=sha(data), dispatch=route,
        caller=dict(start="0x4305850", site="0x43058d7", call=call.hex(), context=t.read(0x43058c4, 32).hex()),
        table=dict(address=hex(TABLE), raw=table.hex(), methods=[hex(SHIM), hex(CLOSURE)]),
        slots={hex(p): hex(t.rela[p][2]) for p in (WAIT, HASH)}, records=[row], supporting=list(rows.values()))


def build_delta(records, bodies_sha, census_sha):
    path = "research/work-items/" + HERE.name + "/"
    ev, src = path+"census.json", path+"bodies.bin"
    r, = records
    require(r["start"] == SHIM and r["end"] == SHIM+62 and r["comparison"]["relocation_qualified"], "shim")
    w = dict(id=WINDOW_PREFIX+"4354360", component="foundation", dependency="rust-core", target="node115",
        start=SHIM, end=r["end"], label="core FnOnce vtable shim for once_cell header hash (0x4354360)",
        target_body_sha256=r["target_body_sha256"], evidence=ev,
        source=dict(path=src, encoding="binary", offset=0, length=62, body_sha256=bodies_sha),
        source_kind="rustc 1.95.0 core FnOnce shim, once_cell 1.21.4 and RE-011 header layout model",
        boundary_basis="Complete .text FDE with matching STT_FUNC, CFI, vtable +24 and GOT destination",
        relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={ev: census_sha, src: bodies_sha})


if __name__ == "__main__":
    first, second = map(Path, sys.argv[1:3])
    data = object_bytes(first)
    require(not first.samefile(second) and data == object_bytes(second), "two separate builds")
    print("node115", SHA, "identical object", sha(data))
    body, doc = analyze(data, first, second)
    for name, payload in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        path = HERE/name
        if sys.argv[3:] == ["--write"]:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name)
        print(sha(payload), name)
