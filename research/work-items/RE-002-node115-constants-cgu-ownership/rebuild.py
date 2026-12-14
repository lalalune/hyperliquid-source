"""Check the defining crate, compiler bytes and relocation records of the constants unit."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import json
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
ROOT = PACKETS.parents[1]
R = runpy.run_path(str(PACKETS / "RE-002-node115-thinlto-constant-references/rebuild.py"))
V, Image, require, digest, encode, TARGET = (R[k] for k in ("V", "Image", "require", "digest", "encode", "TARGET"))
ORIGINAL = PACKETS / "RE-015-node115-constants-thinlto-byte-matches"
WAVE = PACKETS / "RE-001-node115-first-party-wave4-consolidation"


def attribution(symbol):
    if symbol.startswith("_ZN16global_constants"):
        return "global_constants"
    if symbol.startswith("_ZN4core3ptr") and "drop_in_place" in symbol:
        return "core"
    if symbol.startswith("_ZN10serde_core"):
        return "serde_core"
    if symbol.startswith("_ZN10serde_json") or ("serde_json.." in symbol and "as$u20$serde_core.." in symbol):
        return "serde_json"
    raise ValueError(symbol)


def replay(folder):
    image = Image()
    raw = (ORIGINAL / "records.json").read_bytes()
    doc = json.loads(raw)
    bodies = (ORIGINAL / "bodies.bin").read_bytes()
    require(doc["target_sha256"] == TARGET and digest(bodies) == doc["bodies_sha256"], "archive")
    wave = (WAVE / "bodies.bin").read_bytes()
    census = json.loads((WAVE / "census.json").read_bytes())
    prior = {r["start"]: r for r in census["records"] if r["source_packet"] == ORIGINAL.name}
    require(len(prior) == 22 and census["target"]["sha256"] == TARGET, "Wave 4 membership")
    members = defaultdict(list)
    for path in sorted(folder.glob("app-*.o")):
        data = path.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        obj = V["Obj"]("thin", path.name, data)
        for s in obj.syms:
            j = s["shndx"]
            if s["type"] != 2 or j not in obj.func_of or s["value"]:
                continue
            code = obj.section(j)
            fields = [(p, k, add) for p, k, _, add in obj.rel.get(j, [])]
            members[digest(code)].append((s["name"], fields, path.name, j, code))
    counts, totals = Counter(), Counter()
    results = []
    for record in doc["windows"]:
        a, b = (int(record[k], 16) for k in ("start", "end"))
        offset = record["source_offset"]
        sha = record["compiled_body_sha256"]
        source = bodies[offset:offset+b-a]
        require(digest(source) == sha, "original body")
        entry = prior[a]
        wave_at = entry["source_offset"]
        require(entry["component"] == "constants" and entry["end"] == b and
                entry["target_body_sha256"] == record["target_body_sha256"] and
                entry["source_body_sha256"] == sha and wave[wave_at:wave_at+b-a] == source,
                "consolidated source")
        rels = [(f["offset"], f["type"], f["addend"]) for f in record["relocations"]]
        choices = [(n, f, j) for n, fields, f, j, code in members[sha] if fields == rels and code == source]
        require(any(n == record["symbol"] for n, _, _ in choices), "recorded symbol")
        owner, = {attribution(n) for n, _, _ in choices}
        app = owner == "global_constants"
        require(app == (record["attribution"] == "first_party_logic"), "producer attribution")
        target = image.text(dict(start=a, end=b, target_body_sha256=record["target_body_sha256"]))
        result = V["compare"](source, target, record["relocations"])
        require(result["relocation_qualified"] and result["raw_equal_bytes"] == record["raw_equal_bytes"],
                "prior comparison")
        control = bytearray(source)
        masked = {i for off, _, _ in rels for i in range(off, off+4)}
        control[next(i for i in range(len(source)) if i not in masked)] ^= 1
        require(not V["compare"](control, target, record["relocations"])["relocation_qualified"],
                "altered source")
        counts[owner] += 1
        totals[owner] += b-a
        dependency = None if app else ("rust-core" if owner == "core" else "vendored-crates")
        results.append(dict(id=f"node115-fp-w4-{a:x}", start=a, end=b, owner=owner, dependency=dependency,
                            source_sha256=sha, target_body_sha256=digest(target), wave_offset=wave_at,
                            original_symbol=record["symbol"], candidates=choices))
    require(counts == dict(global_constants=5, core=5, serde_core=1, serde_json=11), "owner counts")
    require(totals["global_constants"] == 5231 and sum(totals.values()) == 14354, "byte counts")
    print("Matched 22 compiler inputs and rejected 22 changed sources")
    print(dict(counts), dict(totals))
    return encode(dict(target_sha256=TARGET, input_sha256=digest(raw), wave_sha256=digest(wave),
                       counts=counts, sizes=totals, records=results))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    output = replay(args.objects)
    if args.output:
        with args.output.open("xb") as f:
            f.write(output)
    else:
        require((HERE / "ownership.json").read_bytes() == output, "ownership")
    print(digest(output), "ownership.json")
