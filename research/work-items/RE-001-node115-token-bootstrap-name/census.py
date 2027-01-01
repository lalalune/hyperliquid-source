"""RE-001 #3929 first token name, jemalloc and raw_vec failure dispatch."""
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

WINDOW_PREFIX = "node115-token-bootstrap-name-"
A = 0x421b150
CALLER, SITE, SLOT = 0x3c48b40, 0x3c48d27, 0x64e9668
PLAN = [(11, "_rjem_malloc", 0x64df480, 0x6355830, "dep-native-libraries-02", "node115-native-w3-tls-0315"),
        (62, "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error", 0x64df498, 0x141e264,
         "dep-rust-alloc-01", "node115-std-141e264")]


def sha(b):
    return sha256(b).hexdigest()


def dest(raw, base, q):
    return base+q+4+struct.unpack_from("<i", raw, q)[0]


def helper(t, slot, va, shard, key, sym):
    require(t.rela[slot] == (8, 0, va), "GOT")
    doc = json.loads((ROOT/"research/byte-windows"/(shard+".json")).read_bytes())
    w, = [w for w in doc["windows"] if w["id"] == key]
    require(w["start"] == va and w["end"] == t.fde[va] and sym in w["label"], "helper identity")
    src = w["source"]
    with (ROOT/src["path"]).open("rb") as f:
        f.seek(src["offset"])
        body = f.read(src["length"])
    require(body == t.read(va, t.fde[va]-va) and sha(body) == src["body_sha256"] == w["target_body_sha256"],
            "helper bytes")
    return dict(slot=hex(slot), destination=hex(va), window=key, length=len(body), sha256=sha(body))


def build_delta(records, bodies_sha, census_sha):
    path = "research/work-items/"+HERE.name+"/"
    ev, src = path+"census.json", path+"bodies.bin"
    r, = records
    require(r["start"] == A and r["end"] == A+66 and r["comparison"]["relocation_qualified"], "token")
    if not census_sha: raise ValueError("empty census sha")
    w = dict(id=WINDOW_PREFIX+"421b150", component="l1-shared", target="node115", start=A, end=A+66,
             label="TokenSpec first_token_name (0x421b150), USDC with jemalloc",
             target_body_sha256=r["target_body_sha256"], evidence=ev,
             source=dict(path=src, encoding="binary", offset=0, length=66, body_sha256=bodies_sha),
             source_kind="rustc 1.95.0 ThinLTO name-gate policy with tikv-jemallocator",
             boundary_basis="Full FDE, STT_FUNC and CFI, TokenSpec caller and both helper bindings",
             relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={ev: census_sha, src: bodies_sha})


def main(first, second, write):
    t = Target()
    print("RE-001 #3929 node115", SHA)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        r, = [r for r in csv.reader(f, delimiter="\t") if r[0] == hex(A)]
    require(r[1:4] == [hex(A+66), "66", ""] and not r[-1], "ledger")
    require(t.fde[CALLER] == 0x3c49212 and t.rela[SLOT] == (8, 0, A), "caller")
    ctx = t.read(SITE-8, 44)
    require(ctx[:10] == bytes.fromhex("488dbc24a0000000ff15") and dest(ctx, SITE-8, 10) == SLOT and
            ctx[14:30] == bytes.fromhex("488bb424a0000000488b8424a8000000") and
            ctx[30:35] == bytes.fromhex("807c242808") and ctx[37:42] == bytes.fromhex("807c242908"), "spec")
    print(hex(CALLER), hex(SITE), hex(SLOT), ctx.hex())
    hits = []
    for p in first.glob("coin.coin.*.rcgu.o"):
        o = u.Object(p.read_bytes())
        for names, sc, off, n in o.functions():
            if names[0].endswith("16first_token_name"):
                hits.append((p, o, names[0], sc, off, n))
    (p, o, name, sc, off, n), = hits
    q = second/p.name
    require(not p.samefile(q) and o.data == q.read_bytes(), "two builds")
    src = (first/"coin.rs").read_bytes()
    require(src == (second/"coin.rs").read_bytes(), "probe copy")
    require(n == 66 and off == 0 and t.fde[A] == A+n and len(o.section(sc)) == n, "extent")
    code, spans = o.body(sc, off, n)
    raw = t.read(A, n)
    require(spans == ((11, 4), (62, 4)) and code[22:26] == b"USDC", "allocation")
    masks, links = [], []
    for pos, sym, slot, va, shard, key in PLAN:
        k, idx, add = o.relocations(sc)[pos]
        require((k, add, o.symbol(idx)) == (9, -4, sym) and dest(raw, A, pos) == slot, "binding")
        links.append(dict(symbol=sym, **helper(t, slot, va, shard, key, sym)))
        masks.append(dict(offset=pos, width=4, kind=k, addend=add))
        print(pos, sym, hex(slot), hex(va), links[-1]["length"], "helper bytes")
    stats = compare(code, raw, masks)
    require(stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 58, "stable")
    frame = u.Image(t.b, u.TARGET_NAMES).frame(A)
    require(u.cause(o.frame(sc, off), frame) == "equal" and frame["lsda"] is None, "frame")
    require(not compare(code, t.read(A+1, n), masks)["relocation_qualified"], "start control")
    for i in range(n):
        bad = bytearray(raw)
        bad[i] ^= 1
        match = compare(code, bad, masks)["relocation_qualified"]
        field = next((pos for pos, w in spans if pos <= i < pos+w), None)
        require((not match if field is None else match and dest(bad, A, field) != dest(raw, A, field)), "flip")
    record = dict(source_offset=0, start=A, end=A+n, symbol=name, object_sha256=sha(o.data), probe=src.decode(),
                  source_body_sha256=sha(code), target_body_sha256=sha(raw), target_hex=raw.hex(),
                  caller=hex(CALLER), site=hex(SITE), context=ctx.hex(), links=links, relocations=masks,
                  comparison=stats, cie=frame["cie"].hex(), cfa=frame["cfa"].hex())
    print(hex(A), n, stats["raw_equal_bytes"], "raw, 58 stable, shift and 66 flips rejected")
    doc = dict(target_sha256=SHA, records=[record])
    for path, data in [(HERE/"bodies.bin", code), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
        print(sha(data), path.name)


if __name__ == "__main__":
    require(sys.argv[3:] in ([], ["--write"]), "usage: census.py FIRST SECOND [--write]")
    main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:] == ["--write"])
