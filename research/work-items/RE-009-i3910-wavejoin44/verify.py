"""Join two partial PC32 plans for five checkpoint map visitors."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
ROOT = BASE.parents[1]
sys.path.insert(0, str(BASE / "RE-009-i3910-storage-integration"))
from edges import Elf, SHA, digest, require

STARTS = (0x3c4ff00, 0x3c502c0, 0x3c51d00, 0x3c589e0, 0x3c68540)
PEERS = [BASE / ("RE-009-i3910-" + name) for name in ("wavetype43", "wavepeer43")]


def encode(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def read(p):
    return json.loads(p.read_bytes())


def record(rows, start):
    row, = (r for r in rows if r["start"] == start)
    return row


def plans():
    # No reads of measured bodies, comparison results or either partial output.
    priors = [read(p / "previous.json") for p in PEERS]
    forecasts = [read(p / "forecast.json") for p in PEERS]
    require(set.intersection(*({x["start"] for x in rows} for rows in priors))
            == set(STARTS), "unexpected intersection")
    require(forecasts[0]["sha256"] == forecasts[1]["target_sha256"] == SHA, "node")
    for a in STARTS:
        left, right = (record(r, a) for r in priors)
        require(left == right, "different ancestors")
        raw = left["source"]
        begin, size = raw["offset"], raw["length"]
        prior = (ROOT / raw["path"]).read_bytes()[begin:begin + size]
        require(len(prior) == left["end"] - a == size
                and digest(prior) == raw["body_sha256"], "prior source")
        root = left["relocations"]
        masks = read(ROOT / root["path"])
        for key in root["pointer"]:
            masks = masks[key]
        pair = [record(f["records"], a) for f in forecasts]
        require(sorted(masks, key=lambda f: f["offset"]) == [
            dict(offset=v["offset"], width=4, addend=-4, kind=2) for v in pair
        ], "must consume exactly the two prior PC32 fields")
        require(pair[1]["offset"] == pair[0]["offset"] + 7, "non-adjacent LEAs")
        values = []
        for peer, f in zip(PEERS, pair):
            offset, target = f["offset"], f["target"]
            require((f["kind"], f["addend"]) == (2, -4) and target in f["choices"],
                    "wrong type or candidate")
            word = (target - 4 - (a + offset)).to_bytes(4, "little", signed=True)
            require(word.hex() == f["predicted"] and offset + 4 <= len(prior), "word")
            values.append(dict(peer=peer.name, offset=offset, target=target, word=word.hex()))
        yield left, prior, values


def apply(prior, assignments):
    result = bytearray(prior)
    for f in assignments:
        o = f["offset"]
        result[o:o + 4] = bytes.fromhex(f["word"])
    return bytes(result)


def check():
    entries = list(plans())
    joined = [apply(old, fields) for _, old, fields in entries]
    elf = Elf()
    total = bytearray()
    records = []
    for (row, old, fields), result in zip(entries, joined):
        a, n = row["start"], len(result)
        elf.extent(a, a + n)
        measured = elf.read(a, n)
        require(measured == result and digest(result) == row["target_body_sha256"], "joint body")
        for p, f, other in zip(PEERS, fields, reversed(fields)):
            r = record(read(p / "comparison.json")["records"], a)
            require(r["id"] == row["id"] and r["relocations"] == [
                dict(offset=other["offset"], width=4, kind=2, addend=-4)
            ], "partial mask")
            i = r["source_offset"]
            one = (p / "placed.bin").read_bytes()[i:i + n]
            require(digest(one) == r["source_body_sha256"] and one == apply(old, [f])
                    and one != measured, "partial body")
            require(elf.section(f["target"]) == ".data.rel.ro", "descriptor")
            for bit in range(32):
                alt = dict(f, target=f["target"] ^ (1 << bit))
                delta = alt["target"] - 4 - (a + alt["offset"])
                alt["word"] = (delta & 0xffffffff).to_bytes(4, "little").hex()
                require(apply(old, [alt, other]) != measured, "changed bit")
        swapped = [dict(f, word=(o["target"] - 4 - (a + f["offset"])).to_bytes(
            4, "little", signed=True).hex()) for f, o in zip(fields, reversed(fields))]
        require(apply(old, swapped) != measured, "swapped descriptors")
        old_equal = sum(x == y for x, y in zip(measured, old))
        require(n - old_equal == 8, "prior score")
        records.append(dict(id=row["id"], start=a, end=a + n, fields=fields,
                            prior_equal=old_equal, raw_equal=n, source_offset=len(total),
                            source_body_sha256=digest(result), relocations=[]))
        total.extend(result)
        print(f"{a:#x}  {old_equal} -> {n} / {n} bytes, fields", *(f["offset"] for f in fields))
    print(f"{len(entries)} extents, {len(total)} bytes, 0 masks. Rejected 10 single plans, "
          "5 reversals and 320 single-bit changes.")
    return bytes(total), dict(target_sha256=SHA, placed_sha256=digest(total), records=records)


def proposal(report):
    evidence, placed = (str((HERE / x).relative_to(ROOT)) for x in ("comparison.json", "placed.bin"))
    rows = []
    for prior, _, fields in plans():
        r = record(report["records"], prior["start"])
        source = dict(path=placed, encoding="binary", offset=r["source_offset"],
                      length=r["raw_equal"], body_sha256=r["source_body_sha256"])
        row = dict(prior, evidence=evidence, source=source, prior_candidate=prior)
        del row["relocations"]
        rows.append(row)
    return dict(windows=rows, data_windows=[],
                evidence_sha256={k: digest((ROOT / k).read_bytes()) for k in (evidence, placed)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--proposal", type=Path)
    args = parser.parse_args()
    blob, result = check()
    require(blob == (HERE / "placed.bin").read_bytes(), "placement changed")
    require(encode(result) == (HERE / "comparison.json").read_bytes(), "comparison changed")
    if args.proposal:
        with args.proposal.open("xb") as out:
            out.write(encode(proposal(result)))
