"""RE-001 #3929. Distinguish Display from Debug for the jailed-until argument."""
import csv
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/"research/work-items"
sys.path[:0] = [str(ROOT/"tools"), str(ITEMS/"RE-002-node115-json-l1map-pair-seq")]
from byte_progress import compare
from compare import Target, SHA, require
import unwind_compare_115 as u

WINDOW_PREFIX = "node115-jailed-until-display-"
A, CALLER, SITE = 0x3d526f0, 0x46ef710, 0x46f1816
PLAN = [(15, "NaiveDate", 0x64e1158, 0x1628bc0), (71, "NaiveTime", 0x64e1160, 0x162a760)]


def sha(b):
    return sha256(b).hexdigest()


def dest(raw, base, q):
    return base+q+4+struct.unpack_from("<i", raw, q)[0]


def binding(t, slot, va, ty):
    require(t.rela[slot] == (8, 0, va), "RELATIVE")
    shard = ROOT/"research/byte-windows/dep-vendored-crates-01.json"
    w, = [w for w in json.loads(shard.read_bytes())["windows"] if w["start"] == va]
    require(w["end"] == t.fde[va] and w["dependency"] == "vendored-crates"
            and "chrono (0.4.38)" in w["label"] and ty+"$u20$as$u20$core..fmt..Debug" in w["label"], "helper")
    src = w["source"]
    with (ROOT/src["path"]).open("rb") as f:
        f.seek(src["offset"])
        data = f.read(src["length"])
    raw = t.read(va, t.fde[va]-va)
    require(sha(raw) == w["target_body_sha256"] and sha(data) == src["body_sha256"], "helper digests")
    r = w["relocations"]
    fields = json.loads((ROOT/r["path"]).read_bytes())
    for part in r["pointer"]:
        fields = fields[part]
    stats = compare(data, raw, fields)
    require(stats["relocation_qualified"], "helper bytes")
    return dict(slot=hex(slot), target=hex(va), helper=w["id"], size=len(data), comparison=stats)


def caller(t):
    table, msg = 0x7d8c1c, 0x44f7f3
    head = t.read(CALLER, 23)
    require(t.fde[CALLER]-CALLER == 14879 and head[:10] == bytes.fromhex("4883ec380fb707488d0d")
            and dest(head, CALLER, 10) == table and head[14:] == bytes.fromhex("486304814801c8ffe0"), "dispatch")
    arms = struct.unpack("<418i", t.read(table, 418*4))
    require([i for i, x in enumerate(arms) if x+table == SITE] == [160], "arm")
    ctx = t.read(SITE, 58)
    require(ctx[:19] == bytes.fromhex("4883c70448893c244889e04889442410488d05") and dest(ctx, SITE, 19) == A
            and ctx[23:38] == bytes.fromhex("4889442418488b3e488b7608488d15")
            and dest(ctx, SITE, 38) == msg and dest(ctx, SITE, 49) == 0x64df6f0, "format arguments")
    template = t.read(msg, 16)
    require(template == b"\x0dJailed until \xc0\0", "template")
    print(hex(CALLER), "tag 160", hex(SITE), hex(msg), template)
    return dict(start=CALLER, head=head.hex(), table=table, tag=160, arm=SITE,
                instructions=ctx.hex(), template_address=msg, template=template.hex())


def build_delta(records, bodies_sha, census_sha):
    path = "research/work-items/"+HERE.name+"/"
    ev, src = path+"census.json", path+"bodies.bin"
    r, = records
    require(r["start"] == A and r["end"] == A+75 and r["comparison"]["relocation_qualified"], "Display")
    if len(census_sha) != 64 or any(c not in "0123456789abcdef" for c in census_sha):
        raise ValueError("malformed census sha256")
    w = dict(id=WINDOW_PREFIX+"3d526f0", component="foundation", dependency="rust-core",
             target="node115", start=A, end=A+75, label="core Display for &chrono::NaiveDateTime (Jailed until)",
             target_body_sha256=r["target_body_sha256"], evidence=ev,
             source=dict(path=src, encoding="binary", offset=0, length=75, body_sha256=bodies_sha),
             source_kind="rustc 1.95.0 ThinLTO core reference formatter over chrono 0.4.38",
             boundary_basis="Complete FDE, STT_FUNC and CFI, tag 160 and two chrono Debug targets",
             relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={ev: census_sha, src: bodies_sha})


def main(first, second, write):
    t = Target()
    print("RE-001 #3929 node115", SHA)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        r, = [r for r in csv.reader(f, delimiter="\t") if r[0] == hex(A)]
    require(r[1:4] == [hex(A+75), "75", ""] and not r[-1], "ledger")
    context = caller(t)
    hits = {}
    for p in sorted(first.glob("stamp.stamp.*.rcgu.o")):
        q = second/p.name
        o = u.Object(p.read_bytes())
        require(not p.samefile(q) and o.data == q.read_bytes(), "two builds")
        for names, sc, off, n in o.functions():
            for name in names:
                if "4core3fmtRNt" in name and "13NaiveDateTime" in name:
                    key = "Display" if "7Display3fmt" in name else "Debug"
                    require(key+"3fmt" in name and key not in hits and off == 0
                            and n == len(o.section(sc)) == 75, "STT_FUNC")
                    hits[key] = name, o, sc, n
    name, o, sc, n = hits["Display"]
    require(t.fde[A] == A+n, "FDE")
    raw = t.read(A, n)
    code, spans = o.body(sc, 0, n)
    _, other, idx, _ = hits["Debug"]
    negative, negfields = other.body(idx, 0, n)
    require(spans == negfields == ((15, 4), (71, 4)), "fields")
    require([i for i in range(n) if code[i] != negative[i]] == [31]
            and code[31] == 32 and negative[31] == 84, "space vs T")
    masks, links = [], []
    for pos, ty, slot, va in PLAN:
        k, index, add = o.relocations(sc)[pos]
        sym = o.symbol(index)
        require((k, add) == (9, -4) and ty+"$u20$as$u20$core..fmt..Debug" in sym
                and dest(raw, A, pos) == slot, "binding")
        links.append(dict(symbol=sym, **binding(t, slot, va, ty)))
        masks.append(dict(offset=pos, width=4, kind=k, addend=add))
        print(pos, ty, hex(slot), hex(va), links[-1]["size"], "helper bytes")
    require(not compare(negative, raw, masks)["relocation_qualified"], "Debug control")
    stats = compare(code, raw, masks)
    require(stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 67, "stable")
    frame = u.Image(t.b, u.TARGET_NAMES).frame(A)
    require(u.cause(o.frame(sc, 0), frame) == "equal" and frame["lsda"] is None, "frame")
    require(not compare(code, t.read(A+1, n), masks)["relocation_qualified"], "start control")
    for i in range(n):
        bad = bytearray(raw)
        bad[i] ^= 1
        match = compare(code, bad, masks)["relocation_qualified"]
        field = next((pos for pos, w in spans if pos <= i < pos+w), None)
        require((not match if field is None else match and dest(bad, A, field) != dest(raw, A, field)), "flip")
    record = dict(source_offset=0, start=A, end=A+n, symbol=name, object_sha256=sha(o.data), debug_hex=negative.hex(),
                  source_body_sha256=sha(code), target_body_sha256=sha(raw), target_hex=raw.hex(),
                  caller=context, links=links, relocations=masks,
                  comparison=stats, cie=frame["cie"].hex(), cfa=frame["cfa"].hex())
    print(hex(A), n, stats["raw_equal_bytes"], "raw, 67 stable, shift and 75 flips and Debug rejected")
    doc = dict(target_sha256=SHA, records=[record])
    for path, data in [(HERE/"bodies.bin", code), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
        print(sha(data), path.name)


if __name__ == "__main__":
    require(sys.argv[3:] in ([], ["--write"]), "usage: census.py FIRST SECOND [--write]")
    main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:] == ["--write"])
