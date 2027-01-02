"""Project the unlinked Rust objects. Run from the repository root."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
import unwind_compare_115 as u

WORK = Path("research/work-items")
HERE = Path(__file__).resolve().parent
AA = WORK/"RE-009-i3910-dep-archive-callee"
BB = WORK/"RE-009-node115-archive-value-ownership-units"
CC = WORK/"RE-009-node115-abci-evm-filter-identity"


def digest(b):
    return hashlib.sha256(b).hexdigest()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def read(p):
    return json.loads(p.read_bytes())


def encoded(o):
    return (json.dumps(o, sort_keys=True, indent=2)+"\n").encode()


def fields(rows):
    return [[r["offset"], r.get("symbol", r.get("object_symbol")), r["kind"], r["addend"]]
            for r in rows]


def historical():
    # No prior body comparisons or destination columns in this projection.
    m = {}
    block = read(BB/"records.json")["models"][0]
    raw = (BB/"bodies.bin").read_bytes()
    require(len(raw) == 430 and digest(raw) == block["body_sha256"], "block object")
    m["block"] = dict(body=raw.hex(), fields=fields(block["fields"]), symbol=block["symbol"],
                      cfi=block["cfi"], lsda=block["lsda"], augmentation=block["augmentation"])
    for name, folder, doc, index, n in (
            ("context", "RE-011-evm-hyper-drop-3030f20", "census", 2, 316),
            ("ring", "RE-002-node115-alloc-p03-unit-splits", "records", 52, 754)):
        d = WORK/folder
        row = read(d/(doc+".json"))["records"][index]
        raw = (d/"bodies.bin").read_bytes()[row["source_offset"]:][:n]
        require(digest(raw) == row["source_body_sha256"], "context witness")
        m[name] = dict(body=raw.hex(), fields=fields(row["relocations"]))
    m["header"] = read(WORK/"RE-009-i3910-wire38/compiler.json")["drop_headers"]
    m["tx"] = read(WORK/"RE-009-i3910-context35/objects.json")["transaction"]
    variants = read(WORK/"RE-009-i3910-value-drops/objects.json")
    for size in ("429", "446"):
        m[size] = variants[size]
    return m


def project(deps):
    m = historical()
    for role, pattern, fragment in (("string", "values.values.*.rcgu.o", "6StringNt"),
                                    ("pad", "values.core-*.rcgu.o", "9Formatter3pad")):
        f, = deps.glob(pattern)
        x = u.Object(f.read_bytes())
        i, = [i for i, (_, kind, sec, start, size) in enumerate(x.syms)
              if kind == 2 and size and fragment in x.symbol(i)]
        _, _, sec, start, n = x.syms[i]
        frame = x.frame(sec, start)
        idx, lo, hi = x._sites[sec, start][:3]
        require(start == 0 and n == len(x.section(sec)), "complete STT_FUNC")
        m[role] = dict(symbol=x.symbol(i), body=x.section(sec).hex(),
                       fields=[[off, x.symbol(j), kind, add] for off, (kind, j, add)
                               in sorted(x.relocations(sec).items())],
                       fde=x.section(idx)[lo:hi].hex(), cie=frame["cie"].hex())
    check(m)
    return encoded(m)


def check(m):
    require(historical() == {k: v for k, v in m.items() if k not in ("string", "pad")}, "peer sources")
    require(m["string"]["fields"] == [[16, m["pad"]["symbol"], 9, -4]], "exact pad symbol")
    for i in (27, 29):
        s = read(CC/"paired.json")["records"][i]
        body = (CC/"paired.bin").read_bytes()[s["source_offset"]:][:20]
        require(body.hex() == m["string"]["body"] and s["symbol"] == m["string"]["symbol"],
                "old diagnostic compiler bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("deps", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    data = project(args.deps)
    if args.output:
        args.output.write_bytes(data)
    else:
        require((HERE/"compiler.json").read_bytes() == data, "compiler reproduction changed")
    print("compiler.json", digest(data))
