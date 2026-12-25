"""#3910 historical Foundation pair. Verify archived results or record a fresh compiler experiment."""
import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import struct
import sys

from witness import Blind, NODE, PAIR, SHA, WI, check, inserts, objset, refs, sha, verify
from predict import DIRECT, apply, predict
from byte_progress import compare, compare_data

HERE = Path(__file__).resolve().parent
HOME = WI / HERE.name
DIFFER = [0xc8, 0x132, 0x1bb, 0x299, 0x2ae, 0x343, 0x5f3, 0x729, 0x73e]


def reject(fn, why):
    try:
        fn()
    except ValueError:
        return
    raise ValueError("accepted " + why)


def mismatch(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def strict(candidate, target):
    check(candidate == target, "wrong placed bytes")


def mutate(data):
    for i in range(len(data)):
        bad = bytearray(data)
        bad[i] ^= 1
        reject(lambda: strict(bad, data), "one-bit mutation")
    reject(lambda: strict(data[:-1], data), "truncation")
    reject(lambda: strict(data+b"\0", data), "extension")


def validate(proof, snapshots):
    old = json.loads((HERE / "previous.json").read_bytes())
    changed = [x["offset"] for x, y in zip(*(snapshots[p]["fields"] for p in PAIR), strict=True)
               if x["selected"] != y["selected"]]
    check(changed == DIFFER, "distinct placement fields")
    for pc, prev in zip(PAIR, old, strict=True):
        check((prev["start"], prev["end"], prev["target"], prev["component"], prev.get("dependency")) ==
              (pc, pc+1872, "node115", "foundation", None), "wrong prior owner or extent")
        s = prev["source"]
        src = Path(s["path"]).read_bytes()[s["offset"]:s["offset"]+s["length"]]
        check(sha(src) == s["body_sha256"] and sha(snapshots[pc]["body"]) == prev["target_body_sha256"],
              "prior candidate hash")
        item = json.loads(Path(prev["evidence"]).read_bytes())["records"][prev["relocations"]["pointer"][1]]
        first = snapshots[pc]
        fields = [{k: f[k] for k in ("offset", "kind", "width", "addend")} for f in first["fields"]]
        check(item["start"] == pc and item["end"] == pc+1872 and item["relocations"] == fields,
              "prior object fields")
        if pc == PAIR[0]:
            check(src == proof["raw"] and item["destinations"] == [int(r["selected"], 16) for r in first["fields"]],
                  "uncorrected first candidate")
        else:
            # The later 16-field placement changed source_body_sha256 and raw_equal_bytes.
            # Compare the original compiler hash with compiled_source and rederive the partial body.
            sink = WI / "RE-001-foundation-sink-2dc31b0"
            second, = json.loads((sink / "census.json").read_bytes())["records"]
            check(item["compiled_source"] == old[0]["source"] and
                  second["source_body_sha256"] == sha(proof["raw"]) and
                  (sink / "bodies.bin").read_bytes() == proof["raw"] and
                  second["target_body_sha256"] == prev["target_body_sha256"] and
                  second["relocations"] == fields and second["raw_equal"] == 1773, "unplaced copy")
            wanted = [(f["offset"], int(f["selected"], 16), int(g["selected"], 16))
                      for f, g in zip(snapshots[PAIR[0]]["fields"], first["fields"], strict=True)]
            check(wanted == [(o, a, b) for o, _, a, b in item["referents"]] and
                  second["destinations"] == [b for o, a, b in wanted], "all historic referents")
            fills = {o: a-pc-o-4 for o, a, b in wanted if a == b}
            check(item["filled_fields"] == list(fills) and len(fills) == 16 and
                  apply(proof["raw"], fills) == src and item["raw_equal_bytes"] == 1837,
                  "placement of common destinations")
        proof["baseline"][pc] = compare(src, first["body"], fields)


def changed_reference(r, at, target):
    bad = copy.deepcopy(r)
    for f in bad["fields"]:
        if f["offset"] == at:
            f["to"] = "0x0"
    reject(lambda: verify.check(target, bad), "changed reference")


def judge(target, folder, plans, models, fail):
    rows = refs.windows(folder, target, PAIR, None)
    selected, rejected = [], []
    check(len(rows) == 4, "compare both directions")
    for r in sorted(rows, key=lambda x: (x["start"], x["symbol"])):
        pc = int(r["start"], 16)
        r["harness"] = "foundation-snapshot-rlib"
        verify.check(target, r)
        bad = [f["offset"] for f in r["fields"] if f["class"] not in refs.SAME]
        if r["symbol"] != models[plans[pc]["stride"]].sym:
            check(bad == [0x299, 0x2ae, 0x5f3, 0x729, 0x73e], "crossed layout not rejected")
            rejected.append(r)
        else:
            check(not bad and len(r["fields"]) == 25 and bytes.fromhex(r["body"]) == plans[pc]["body"],
                  "reference check differs from independent placement")
            for f in r["fields"]:
                changed_reference(r, f["offset"], target)
            selected.append(r)
    check(len(selected) == len(rejected) == 2, "layout selection")
    fail["crossed"] = rejected
    print(verify.summary(selected))
    return selected


def codes(target, plans, models, info, fail):
    out, placed = [], bytearray()
    seen = set()
    flips = alternatives = 0
    for pc in PAIR:
        plan = plans[pc]
        linked, fields, w = plan["body"], plan["fields"], plan["stride"]
        b, n = models[w], len(linked)
        code = target.elf.body(pc, n)
        check(sha(code) == sha(linked) and n == 1872 and target.elf.fdes[pc]["end"] == pc+n, "body")
        stats = compare(b.raw, code, fields)
        check(stats["raw_equal_bytes"] == 1773 and stats["equal_non_relocation_bytes"] == 1772
              and stats["relocation_qualified"] and compare(linked, code, [])["raw_equal"], "comparison")
        for shift in (-1, 1):
            reject(lambda: strict(linked, target.elf.body(pc+shift, n)), "shifted start")
        mutate(linked)
        flips += n
        refs_by_off = {f["offset"]: f["displacement"] for f in fields}
        for f in fields:
            o = f["offset"]
            check(o+pc+4+struct.unpack_from("<i", code, o)[0] == int(f["selected"], 16), "destination")
            reject(lambda: strict(apply(b.raw, {i: x for i, x in refs_by_off.items() if i != o}), code),
                   "omitted relocation")
            reject(lambda: strict(apply(linked, {o: f["displacement"]+1}), code), "shifted binding")
            for other in f["choices"]:
                if other != f["selected"]:
                    reject(lambda: strict(apply(linked, {o: int(other, 16)-pc-o-4}), code), "alternate copy")
                    alternatives += 1
        twin = plans[next(p for p in PAIR if p != pc)]["fields"]
        swapped = apply(b.raw, {f["offset"]: int(f["selected"], 16)-pc-f["offset"]-4 for f in twin})
        reject(lambda: strict(swapped, code), "other stride")
        check(compare(swapped, code, fields)["relocation_qualified"], "crossing should pass just the mask")
        fail[hex(pc)] = dict(crossed_destinations=swapped.hex(), differing_bytes=mismatch(swapped, code))
        uw = {}
        for key, (addr, data) in plan["tables"].items():
            strict(data, target.read(addr, len(data)))
            if addr not in seen:
                mutate(data)
                flips += len(data)
                seen.add(addr)
            uw[key] = dict(address=hex(addr), length=len(data), sha256=sha(data), bytes_hex=data.hex())
        raw_metadata = {k: s.hex() for k, s in zip(("cie", "fde", "lsda"), b.metadata(), strict=True)}
        out.append(dict(start=pc, end=pc+n, stride=w, symbol=b.sym, fields=fields, sites=plan["sites"],
                        source_offset=len(placed), source_body_sha256=sha(linked), target_body_sha256=sha(code),
                        metadata=uw, compiled_metadata=raw_metadata, baseline=info["baseline"][pc], raw=stats))
        placed.extend(linked)
        print(f"{pc:#x} stride {w} raw {stats['raw_equal_bytes']}/{n} outside 1772/1772 "
              f"previous {info['baseline'][pc]['raw_equal_bytes']} placed {n}/{n} {sha(linked)}")
    check(flips == 4112, "mutation count")
    print(f"PASS {flips} single-byte low-bit mutations, truncations and extensions, 4 body shifts, "
          f"50 omitted fields, 50 shifted bindings, {alternatives} alternative copies, 2 crossed layouts")
    return out, bytes(placed)


def path_bytes(target, models, evidence):
    path = int(evidence["constants"]["selected_path"], 16)
    for b in models.values():
        owner, sec, *_ = b.build.find(b.name(0x680))
        _, symbol, _ = owner.relocations(sec)[0]
        _, _, s, pos, _ = owner.syms[symbol]
        data = owner.section(s)
        check(pos == 0 and owner.section_name(s) == ".rodata.str1.1" and
              data == b"base/src/l1_map/entry.rs\0", "literal section")
        check(compare_data(data, target.read(path, len(data)), [], target.node.pointer, path)["raw_equal"],
              "entry path")
    mutate(data)
    print(f"PASS {path:#x} compiler path {len(data)} B including terminator, 25 mutations")
    return data


def static(builds, controls):
    p, q, minor, neg = builds
    check(p[1] == q[1] and len(p[1]) > 0, "two builds differ")
    print(f"Two clean Rust rlib builds agree on {len(p[1])} post-ThinLTO ET_REL objects")
    main, alt, inline = [inserts(b[0]) for b in (p, minor, neg)]
    for w, b in main.items():
        g = inline[w]
        check(g.raw == b.raw and g.masks == b.masks and alt[w].raw == b.raw, "control insert body")
        controls[str(w)] = {}
        for name, off, helper, field, size in (("BTreeMap", 0x1bb, "driftsort_main", 0x176, 431),
                                               ("VecDeque", 0x299, "grow", 0x2b, 316)):
            x, y = b.child(off), g.child(off)
            check(len(x.raw) == size and len(y.raw) == size-1 and helper in x.name(field) and
                  helper in y.name(field-1) and (x.rels[field][0], y.rels[field-1][0]) == (9, 4),
                  "GOT vs direct control")
            controls[str(w)][name] = dict(primary_size=size, primary_sha256=sha(x.raw), inline=y.raw.hex(),
                                          inline_symbol=y.sym, inline_referent=y.name(field-1))
        check(len(alt[w].child(0x729).raw) == 251 and b.name(0x73e) != b.child(0x132).name(0x82),
              "partition counterexample")
        controls[str(w)]["partition"] = dict(local=alt[w].child(0x729).raw.hex(),
                                              promoted=alt[w].name(0x73e), iterator=alt[w].child(0x132).name(0x82))
    print("PASS automatic inlining gives 430/315 B vs 431/316 B, 9 CGUs give 251 B local vs 952 B")
    return main, alt


def encode(data):
    return (json.dumps(data, indent=2)+"\n").encode()


def run(folders):
    fail = {}
    builds = [objset(f) for f in folders]
    models, alt = static(builds, fail)
    raw = NODE.read_bytes()
    check(sha(raw) == SHA, "node #115 SHA-256")
    print("Linux x86-64 #115", SHA)
    result = None
    for fill in (0, 0xa5):
        blind = Blind(raw, fill, models[200].metadata())
        for section, a, n in blind.hidden:
            reject(lambda: blind.read(section, a, 1), "hidden prefix")
            reject(lambda: blind.read(section, a+n-1, 1), "hidden suffix")
        trial = predict(blind, models, alt)
        if result is not None:
            check(result == trial, "measured bytes changed prediction")
        result = trial
        del blind
    del raw
    plans, evidence = result
    print("PASS both text bodies, both FDEs and both LSDAs hidden together with fills 00 and a5")
    target = refs.Target()
    info = dict(raw=models[200].raw, baseline={})
    validate(info, plans)
    print("PASS original two unlinked rows and 16-field revision of the second, nine distinct destinations")
    records = judge(target, folders[0], plans, models, fail)
    details, placed = codes(target, plans, models, info, fail)
    path = path_bytes(target, models, evidence)
    doc = dict(target_sha256=SHA, builds={key: b[1] for key, b in zip(
        ("primary", "alias", "inline"), (builds[0], builds[2], builds[3]), strict=True)},
        compiled_body=info["raw"].hex(), evidence=evidence, records=details)
    return {"records.json": encode(records), "comparison.json": encode(doc), "controls.json": encode(fail),
            "placed.bin": placed, "entry.bin": path}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", action="store_true", help="replace this packet's own outputs")
    parser.add_argument("folders", nargs=4, type=Path)
    args = parser.parse_args()
    check(len(set(f.resolve() for f in args.folders)) == 4, "separate build directories")
    for name, data in run(args.folders).items():
        if args.record:
            (HERE / name).write_bytes(data)
        strict((HERE / name).read_bytes(), data)
        print(sha(data), name)


if __name__ == "__main__":
    main()
