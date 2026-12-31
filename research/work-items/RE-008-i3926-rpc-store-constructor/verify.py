"""Rebuild, link and check the store constructor and the cleanup path it exposes."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build
import compare_link as link
import targets as plan
from build import HERE, ROOT
from byte_progress import digest, require


def inputs():
    for line in (HERE / "inputs.sha256").read_text().splitlines():
        expected, name = line.split("  ")
        require(digest((ROOT / name).read_bytes()) == expected, f"changed input {name}")


def callers(node):
    require(node.relative[0x64E7488] == plan.CTOR, "incoming slot")
    for pc in (0x2AF1989, 0x2CBD05E):
        ins = node.image.body(pc, 6)
        require(ins[:2] == b"\xff\x15" and link.rel32(ins, pc, 2) == 0x64E7488,
                "incoming instruction")


def control_offsets(original, changed):
    require(len(original) == len(changed), "control length")
    return [[i, x, y] for i, (x, y) in enumerate(zip(original, changed)) if x != y]


def history(folder):
    prior = json.loads((plan.ORIGINAL / "census.json").read_bytes())["records"][0]
    extract = plan.PRIOR["extract"]
    original = extract(folder / "base")[1].data()
    require(original == (plan.ORIGINAL / "bodies.bin").read_bytes() and len(original) == 1127,
            "unmatched original")
    for kind, edits in prior["controls"].items():
        require(control_offsets(original, extract(folder / kind)[1].data()) == edits,
                "historical control")
    return dict(bytes=len(original), sha256=digest(original), controls=prior["controls"])


def boundaries(node, local, bindings, family):
    # These lengths are diagnostics only. A repeated local text size does not
    # make a helper a match. Include the worker poll reached via its vtable.
    remaining = []
    for dst, (ref, _) in sorted(bindings.items()):
        if dst in family or dst in plan.DATA or dst in plan.IMPORTS or dst == plan.RESUME:
            continue
        pc = local.relative.get(ref) if dst in plan.SLOTS else ref
        remaining.append((plan.SLOTS.get(dst, dst), pc))
    if plan.CTOR in family:
        remaining.append((plan.PRIOR["END"], local.relative[bindings[plan.VT][0]+24]))
    return [dict(target=hex(va), node_length=node.image.frame(va)["range"],
                 probe_length=local.image.frame(pc)["range"] if pc in local.image.fdes else None)
            for va, pc in sorted(remaining)]


def collect(out, node, controls):
    records, boundaries_by_build = [], {}
    bodies = bytearray()
    for folder, name, plan_group in (("rpc", "rpc", plan.RPC),
                                     ("observer", "inspect", plan.PROFILE)):
        matched, bindings, local = link.resolve(out / folder, name, plan_group, node)
        for start, rec in matched.items():
            rec.update(build=folder, source_offset=len(bodies))
            bodies.extend(bytes.fromhex(rec.pop("raw")))
            records.append(rec)
        boundaries_by_build[folder] = boundaries(node, local, bindings, plan_group)
    doc = dict(sha256=plan.SHA, baseline=history(out / "old"), records=records,
               outside_comparison=boundaries_by_build)
    if controls:
        results = []
        for kind in ("same_mode", "wrong_limit"):
            body = plan.PRIOR["extract"](out / "rpc" / kind)[1].data()
            changed = control_offsets(bytes(bodies[:1120]), body)
            require(changed and (kind != "wrong_limit" or changed == [[466, 136, 135]]),
                    "argument control")
            results.append(dict(name=kind, body_sha256=digest(body), changes=changed))
        doc["controls"] = results
    return bytes(bodies), doc


def check_record(node, record, body):
    start = record["start"]
    frame = node.image.frame(start)
    require(start + frame["range"] == record["end"] and len(body) == frame["range"],
            "complete FDE")
    fields = record["relocations"]
    require([f["destination"] for f in fields] == (plan.RPC | plan.PROFILE)[start],
            "endpoint plan")
    for item in fields:
        dst = item["destination"]
        expected = 2 if dst in plan.DATA else 9 if dst in plan.SLOTS or dst in plan.IMPORTS else 4
        require(item["kind"] == expected, "relocation role")
    target = node.image.body(start, len(body))
    require(link.encode(body, fields, start) == target, "body placement")
    require(record["source_body_sha256"] == digest(body)
            and record["target_body_sha256"] == digest(target), "body hash")
    saved = record["unwind"]
    require(saved["cie"] == frame["cie"].hex() and saved["personality"] == frame["personality"],
            "personality")
    program = bytes.fromhex(saved["cfa"])
    require(program == frame["cfa"] or
            (start == 0x52514E0 and program == frame["cfa"] + bytes(4)), "CFA")
    require(saved["table"] == (frame["lsda"] or b"").hex() and
            [tuple(site) for site in saved["sites"]] == (frame["sites"] or []), "exception routes")


def verify(node, bodies, doc):
    callers(node)
    require(doc["sha256"] == plan.SHA, "wrong target")
    require([r["start"] for r in doc["records"]] == [*plan.RPC, *plan.PROFILE], "scope")
    offset = 0
    for row in doc["records"]:
        require(row["source_offset"] == offset, "source position")
        end = offset + row["end"] - row["start"]
        check_record(node, row, bodies[offset:end])
        offset = end
    require(offset == len(bodies), "unclaimed source data")


def rebuild(node, twice=False):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        scratch = Path(tmp)
        deps = build.libraries(scratch / "deps")
        build.compile_all(scratch / "first", deps)
        bodies, doc = collect(scratch / "first", node, True)
        if twice:
            build.compile_all(scratch / "second", deps, False)
            again, other = collect(scratch / "second", node, False)
            require(bodies == again and other == {k: v for k, v in doc.items() if k != "controls"},
                    "second pair of links")
            print("Two independent pairs of links agree, sharing only the dependencies")
        return bodies, doc


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--twice", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    inputs()
    node = link.Bindings(link.elf.load_target())
    bodies, doc = rebuild(node, args.twice)
    verify(node, bodies, doc)
    for name, payload in (("bodies.bin", bodies),
                          ("records.json", (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode())):
        path = HERE / name
        if args.write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, f"output mismatch {name}")
        print(name, digest(payload))
    print("RE-008 #3926 Linux x86-64 node #115", plan.SHA)
    print("prior", doc["baseline"])
    print("negative controls", doc["controls"])
    for r in doc["records"]:
        print(r["build"], hex(r["start"]), r["end"] - r["start"], "raw", r["raw_equal"],
              "fields", len(r["relocations"]), "CFA padding", r["unwind"]["object_and_link_padding"],
              "sites", len(r["unwind"]["sites"]))
    print(len(doc["records"]), "placed bodies", len(bodies), "bytes")


if __name__ == "__main__":
    main()
