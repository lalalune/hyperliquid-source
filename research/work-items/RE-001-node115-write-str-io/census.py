"""Compare two #115 format adapters and all their companion methods."""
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

WINDOW_PREFIX = "node115-write-str-io-"
CASES = {
    0x4750cd0: (0x64954f0, 0x4750600, 0x4750960, 0x474c3a0, 303, "0x34d1a4"),
    0x4750d10: (0x64955b0, 0x474ff00, 0x47509e0, 0x4737a00, 362, "0x34d1b4"),
}


def sha(data):
    return sha256(data).hexdigest()


def analyze(data):
    t = Target()
    im = unwind.Image(t.b, unwind.TARGET_NAMES)
    obj = unwind.Object(data)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {r[0]: r for r in csv.reader(f, delimiter="\t") if r[0] in map(hex, CASES)}
    functions = {s: (names[0], off, n) for names, s, off, n in obj.functions()}
    table, = [s for s in range(len(obj.sh)) if len(obj.section(s)) == 48
              and set(obj.relocations(s)) == {0, 24, 32, 40}]
    layout = obj.section(table)
    require(layout == struct.pack("<6Q", 0, 16, 8, 0, 0, 0), "adapter layout")
    records, support = [], {}
    children = {}
    for start, (vt, char, fmt, writer, length, lsda) in CASES.items():
        require(ledger[hex(start)][1:4] == [hex(start+62), "62", lsda]
                and not ledger[hex(start)][-1], "S3 row")
        require(t.fde[0x4750a10] == 0x4750a10+211 and t.fde[writer] == writer+length and t.read(vt, 48) == layout, "target family")
        require([p for p, v in t.rela.items() if v == (8, 0, start)] == [vt+24], "unique slot")
        require(not any(vt+q in t.rela for q in (8, 16)), "layout fields")
        shared = [(writer, "Write9write_all"), (0x4750a10, "drop_in_place$LT$core..result"),
                  (0x63f0a50, "_Unwind_Resume")]
        roles = {
            0: (0x4750a00, "drop_in_place", (5,), [shared[1]]),
            24: (start, "9write_str", (11, 28, 58), shared),
            32: (char, "10write_char", (157, 174, 204), shared),
            40: (fmt, "9write_fmt", (9, 15), [(vt, "table"), (0x64df6f0, "fmt5write")]),
        }
        family = {}
        for slot, (addr, token, offsets, expected) in roles.items():
            kind, idx, bias = obj.relocations(table)[slot]
            _, _, section, pos, _ = obj.syms[idx]
            name, off, n = functions[section]
            require((kind, bias, pos, off) == (1, 0, 0, 0) and token in name, "table method")
            require(t.rela[vt+slot] == (8, 0, addr) and t.fde[addr] == addr+n, "target method")
            code, spans = obj.body(section, off, n)
            raw = t.read(addr, n)
            require(spans == tuple((q, 4) for q in offsets), "operand positions")
            masks, links = [], []
            for q, (dest, hint) in zip(offsets, expected, strict=True):
                k, ix, add = obj.relocations(section)[q]
                sym, _, sc, value, _ = obj.syms[ix]
                symbol = obj.text(sym) or obj.section_name(sc)
                require((k, add, value) == ({9: 2, 15: 9}.get(q, 4), -4, 0), "relocation")
                if hint == "table":
                    require(sc == table, "back reference")
                else:
                    require(hint in symbol, "callee")
                if dest in (writer, 0x4750a10):
                    require(children.setdefault(hint, sc) == sc, "child section")
                require(addr+q+4+struct.unpack_from("<i", raw, q)[0] == dest, "linked destination")
                masks.append(dict(offset=q, width=4, kind=k, addend=add))
                links.append(dict(symbol=symbol, destination=hex(dest), operand=raw[q:q+4].hex()))
            metrics = compare(code, raw, masks)
            require(metrics["relocation_qualified"], "method instructions")
            f, target = obj.frame(section, off), im.frame(addr)
            if slot == 24:
                require(unwind.cause(f, target) == "padding" and
                        f["cfa"] == target["cfa"] + bytes(4), "four trailing DW_CFA_nop")
            else:
                require(unwind.cause(f, target) == "equal", "sibling CFI and exception table")
            row = dict(start=addr, end=addr+n, symbol=name, target_hex=raw.hex(), source_hex=code.hex(),
                       source_body_sha256=sha(code), target_body_sha256=sha(raw), links=links,
                       target_cfa=target["cfa"].hex(), cfa=f["cfa"].hex(), cie=f["cie"].hex(), lsda=(f["lsda"] or b"").hex(),
                       comparison=metrics, relocations=masks)
            print(hex(addr), n, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"], "stable")
            if slot != 24:
                family[hex(slot)] = row
                continue
            require("default_write_fmt..Adapter" in name and n == 62 and
                    t.read(int(lsda, 16), len(f["lsda"])) == f["lsda"], "adapter LSDA")
            require(unwind.cause(dict(f, range=n-1), target) == "range", "short extent")
            for i in range(n):
                bad = bytearray(raw)
                bad[i] ^= 1
                passes = compare(code, bad, masks)["relocation_qualified"]
                field = next((j for j, q in enumerate(offsets) if q <= i < q+4), None)
                if field is None:
                    require(not passes, "stable corruption")
                else:
                    q = offsets[field]
                    require(passes and addr+q+4+struct.unpack_from("<i", bad, q)[0] !=
                            expected[field][0], "operand redirect")
            records.append(dict(row, source_offset=0, table=hex(vt), lsda_address=lsda))
        require(family["0x20"]["links"][0]["destination"] == records[-1]["links"][0]["destination"],
                "char and str writer")
        support[hex(vt)] = dict(layout=layout.hex(), siblings=family)
    left, right = records
    require(left["source_hex"] == right["source_hex"] and
            left["links"][0]["destination"] != right["links"][0]["destination"], "writer swap")
    gaps = {hint: functions[sc][2] for hint, sc in children.items()}
    print("child sizes in representative", gaps)
    return bytes.fromhex(left["source_hex"]), dict(target_sha256=SHA, object_sha256=sha(data),
        records=records, supporting=support, representative_child_sizes=gaps)


def build_delta(records, bodies_sha, census_sha):
    path = "research/work-items/" + HERE.name + "/"
    ev, src = path+"census.json", path+"bodies.bin"
    windows = []
    require(all(len(s) == 64 and all(c in '0123456789abcdef' for c in s) for s in (bodies_sha, census_sha)), "evidence digests")
    require([r["start"] for r in records] == list(CASES), "twins")
    for i, r in enumerate(records):
        a = r["start"]
        require(r["end"] == a+62 and r["source_body_sha256"] == bodies_sha and
                r["comparison"]["relocation_qualified"], "adapter")
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), component="foundation",
            dependency="rust-std", target="node115", start=a, end=a+62,
            label="std::io::default_write_fmt::Adapter<T> fmt::Write::write_str ("+hex(a)+")",
            target_body_sha256=r["target_body_sha256"], evidence=ev,
            source=dict(path=src, encoding="binary", offset=0, length=62, body_sha256=bodies_sha),
            source_kind="rustc 1.95.0 std::io::Write::write_fmt, File representative, shared adapter",
            boundary_basis="Full FDE and STT_FUNC, CFI and LSDA, vtable +24, writer confirmed by +32",
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={ev: census_sha, src: bodies_sha})


if __name__ == "__main__":
    first, second = (Path(p)/"file.o" for p in sys.argv[1:3])
    data = first.read_bytes()
    require(not first.samefile(second) and data == second.read_bytes(), "two separate builds")
    print("node115", SHA, "identical object", sha(data))
    body, doc = analyze(data)
    for name, payload in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        path = HERE/name
        if sys.argv[3:] == ["--write"]:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name)
        print(sha(payload), name)
