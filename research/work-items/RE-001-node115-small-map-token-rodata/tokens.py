"""Place the remaining SmallMap JSON token switches from two ThinLTO profiles."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
sys.path.insert(0, str(PACKETS / "RE-001-node115-reader-variant-rodata"))
import variants

t = variants.tables
require = t.require
PRIOR = PACKETS / "RE-002-node115-elf-json-small-map"
FAMILY = "small-map-token"
PROFILES = ["reference"]


def candidates(out, bodies):
    by_body = defaultdict(list)
    for profile in PROFILES:
        paths = sorted((out / profile / "objects").glob("*.o"))
        require(bool(paths), profile)
        for obj in t.objects.load(paths):
            for _, (name, _, _, sec, value, n) in obj.funcs:
                if value or n != obj.secs[sec][4] or obj.body(sec) not in bodies:
                    continue
                fields = obj.rela(sec)
                for off, kind, sym, add in fields:
                    ro = obj.syms[sym][3]
                    if (off == 165 and kind == 2 and add == -4 and 0 < ro < len(obj.secs)
                            and obj.secs[ro][0].startswith(".rodata.")
                            and obj.secs[ro][1:3] == (1, t.objects.ALLOC)
                            and obj.secs[ro][4] == 132):
                        by_body[obj.body(sec)].append((profile, obj, name, sec, ro))
    return by_body


def compare(out):
    node = t.scan.Node()
    prior = json.loads((PRIOR / "records.json").read_bytes())
    require(prior["target_sha256"] == t.scan.SHA256, "reference target")
    frames = {r["start"]: r["end"] for r in t.fde_extents(node.data)[1] if r["section"] == ".text"}
    registry = t.bp.load_registry(t.ROOT, "research/byte-windows.json")
    code = {r["start"]: r for r in registry["windows"] if r["target"] == "node115"}
    del registry
    roots = [r for r in prior["records"] if r["role"] == "SmallMap::deserialize"]
    require(len(roots) == 242, "reader set")
    inputs = candidates(out, {bytes.fromhex(prior["models"][r["model"]]["body"]) for r in roots})
    results, counts = {}, Counter()
    for r in roots:
        f, end = r["start"], r["end"]
        target = node.read(f, end-f)
        require(frames[f] == code[f]["end"] == end and r["fits"] == 1
                and t.digest(target) == code[f]["target_body_sha256"] == r["sha256"]
                and code[f].get("comparison_mode") != "extent-mismatch", "reader extent")
        model = prior["models"][r["model"]]
        field, = [x for x in model["fields"] if "table" in x]
        off = field["offset"]
        a = f + off + 4 + struct.unpack_from("<i", target, off)[0]
        if not 0x610614 <= a <= 0x6153f0:
            continue
        require(off == 165 and target[148:165].hex() == "448d47a54183f8200f87cc000000488d35"
                and target[169:179].hex() == "4e6304864901f041ffe0", "token guard and dispatch")
        text = bytes.fromhex(model["body"])
        matches = []
        for profile, obj, name, sec, ro in inputs[text]:
            placed = t.place(obj, sec, ro, obj.rela(sec), f, node)
            if not placed:
                continue
            base, body, refs, secondary = placed
            require(base == a and len(refs) == 1 and not secondary, "single base")
            local = [base+x-f for x, in struct.iter_unpack("<i", body)]
            require(local == field["table"], "case offsets")
            matches.append((profile, name, body, refs, local, obj, sec, ro))
        require(matches and len({m[2] for m in matches}) == 1, "missing or ambiguous " + hex(f))
        profile, name, body, refs, local, obj, sec, ro = matches[0]
        row = dict(va=hex(a), size=len(body), build=profile, consumer=hex(f), length=len(text),
                   component=code[f]["component"], dependency=code[f].get("dependency"),
                   symbol=name, input_sha256=t.digest(text), refs=refs, secondary_cells=0,
                   model=r["model"], code_section=sec, data_section=ro)
        undo = variants.original_body(code[f], row, obj, sec, node)
        counts[profile, bool(undo)] += 1
        special = {chr(91+i): x for i, x in enumerate(local) if x != local[1]}
        require(list(special) == list("[fnt{") and len(set(local)) == 6, "tag partition")
        require(a not in results and body == node.read(a, 132), "placed table")
        for shift in (-4, 4):
            require(body != node.read(a+shift, 132), "shift")
        for i in (0, 66, 131):
            bad = bytearray(body)
            bad[i] ^= 1
            require(t.bp.compare_data(bad, body, [], {}, a)["raw_difference_offsets"] == [i], "bit")
        results[a] = row, body
    require(len(results) == 114 and counts == {("reference", False): 55, ("reference", True): 59},
            "reader count and registry placement")
    require(all(r["component"] == "foundation" and r["dependency"] is None
                for r, _ in results.values()), "owner")
    require(len({b for _, b in results.values()}) == 114, "substitution")
    groups = defaultdict(list)
    for a, (row, body) in sorted(results.items()):
        groups[row["model"]].append((a, int(row["consumer"], 16), body))
    pairs = 0
    for group in groups.values():
        for i, (a, f, x) in enumerate(group):
            for b, g, y in group[i+1:]:
                shift = g-f-(b-a)
                require(shift and all(v-u == shift for (u,), (v,) in
                                      zip(struct.iter_unpack("<i", x), struct.iter_unpack("<i", y),
                                          strict=True)), "sibling shift")
                pairs += 1
    require(len(groups) == 29, "model count")
    print("55 direct code inputs, 59 recovered from placed operands")
    print(len(groups), "reader models,", pairs, "same-model pairs with every cell displaced")
    print("114 distinct placed tables, each with five special tokens and 28 shared cases")
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    t.BUILDS = PROFILES
    t.REPORT = (HERE / "records.json").relative_to(t.ROOT).as_posix()
    t.SOURCE = (HERE / "linked.bin").relative_to(t.ROOT).as_posix()
    t.register(compare(args.out), args.register, family=FAMILY)
    t.objdump_check.HERE = HERE
    t.objdump_check.main()
