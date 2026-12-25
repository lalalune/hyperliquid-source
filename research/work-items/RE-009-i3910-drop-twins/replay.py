#!/usr/bin/env python3
"""Offline, static-only placement, followed by a distinct raw evaluation."""
import argparse
from collections import Counter
from copy import copy
import importlib.util
import json
from pathlib import Path
import struct
import sys

from capture import HERE, WORK, capture, sha, sources

KEY = "RE-009-i3910-drop-twins"
PREV = WORK + "RE-009-i3910-storage-relocations-wave3/"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def canonical(obj):
    return (json.dumps(obj, indent=1, sort_keys=True) + "\n").encode()


def blind(n, im, held, fill, hub, compiler):
    from predict import one, predict
    from byte_progress import require
    t, view = copy(n), copy(im)
    data = bytearray(n.data)
    for a, size in held.items():
        off = im._offset(".text", a)
        data[off:off+size] = bytes([fill])*size
    for key in (".eh_frame_hdr", ".eh_frame", ".gcc_except_table"):
        s = im.secs[key]
        data[s["offset"]:s["offset"]+s["size"]] = bytes([fill])*s["size"]
    t.data = view.data = bytes(data)
    view._frames, view.cies = {}, {}
    t.fdes = view.fdes = {k: v for k, v in n.fdes.items() if k not in held}
    t.index = {i for i in n.index if i[0] not in held}
    common, proof = hub.dynamic(view)
    names = [s[0] for s in view._symtab(".dynsym", ".dynstr")]
    rels = list(struct.iter_unpack("<QQq", hub.section(view, ".rela.dyn")))
    for key in ("close", "write", "__errno_location"):
        common[key] = one((a for a, info, v in rels if info & 0xffffffff == 6 and not v
                           and names[info >> 32] == key), key)
    plan, groups, witnesses = predict(t, held, compiler, common)
    return dict(plan=plan, groups=groups, witnesses=witnesses, anchors=proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=HERE.parents[2])
    parser.add_argument("--objects", nargs="+", type=Path)
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--blind", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    sys.path[:0] = [str(root / "tools"), str(root / WORK / "RE-009-node115-abci-checkpoint-execution")]
    from byte_progress import require
    from verify import Target
    from unwind_compare_115 import Image
    import capstone
    spec = importlib.util.spec_from_file_location("hub", root / WORK / "RE-009-i3910-hub-link/replay.py")
    hub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hub)
    compiler = json.loads((HERE / "compiler.json").read_bytes())
    require(sources(root) == compiler["sources"], "probe inputs")
    for directory in args.objects or []:
        require(capture(root, directory) == compiler, "object re-extraction")
    print("Python", sys.version.split()[0], "Capstone", capstone.__version__, "compiler bodies",
          len(compiler["bodies"]), "matching offline builds", len(args.objects or []))
    held = {int(pc, 0): size for pc, size in json.loads((HERE / "subjects.json").read_bytes()).items()}
    require(len(held) == 44 and sum(held.values()) == 5257, "scope")
    n = Target()
    require(sha(n.data) == SHA, "different target")
    im = Image(n.data, {hub.WITNESSES["rust_eh_personality"][0]: "rust_eh_personality"})
    require(all(im.fdes[a]["end"] == a + size and (a, im.fdes[a]["fde"]) in n.index
                for a, size in held.items()), "boundary")
    print("node #115", SHA, len(n.data))
    a = blind(n, im, held, 0x55, hub, compiler)
    b = blind(n, im, held, 0xcc, hub, compiler)
    require(a == b, "poison dependence")
    print("all bodies and unwind table bytes withheld twice", len(a["plan"]), "predicted",
          "SHA-256", sha(canonical(a)))
    require(sha(canonical(a)) == "b4558bcf71a2560413d0e3989ace76091fe8dd980a16f613fb3d767aaa07eabc",
            "redacted result drifted")
    if args.controls:
        reject_inputs(n, im, held, hub, compiler, a)
    if args.blind:
        return
    evaluate(root, n, im, held, a, compiler, args.write)



def reject_inputs(n, im, held, hub, compiler, proof):
    """Exercise independent disjoint-source selection failures before any comparison."""
    from byte_progress import require
    from copy import deepcopy
    first = {}
    for a, outcome in proof["plan"].items():
        first.setdefault(outcome["role"], outcome["evidence"])
    cases = (
        (first["buffer"]["caller"], first["buffer"]["normal"]+21, "main close"),
        (first["table"]["caller"], 43, "three normal Arc releases"),
        (first["into"]["caller"], 290, "bulk Arc"),
        (proof["groups"]["options"]["blocks"][0], 26, "cache"),
        (first["wide"]["other"], 376, "alternate storage form"),
        (first["current"]["path"][-1], 8, "sibling aggregate"),
        (None, None, "method families"),
    )
    for va, off, reason in cases:
        # Mutate a disjoint source before the redaction pass. Neither view is
        # the object used by the subsequent measured-window verification.
        changed, model = copy(n), deepcopy(compiler)
        if va is None:
            model["tables"]["integer"]["type_id"] = "00"*16
            label = "integer TypeId"
        else:
            require(va in n.fdes and va not in held and va+off < n.fdes[va]["end"], "control overlap")
            data = bytearray(n.data)
            data[im._offset(".text", va+off)] ^= 1
            changed.data = bytes(data)
            del data
            label = hex(va+off)
        try:
            blind(changed, im, held, 0x55, hub, model)
        except ValueError as err:
            require(reason in str(err), f"unexpected control failure at {label}: {err}")
            print("redacted input rejected", label, reason)
        else:
            raise ValueError("accepted corrupt input "+label)


def inspect_frame(im, start, row):
    from unwind_compare_115 import trimmed
    target = im.frame(start)
    state = {k: (target[k] or b"").hex() for k in ("cie", "cfa", "lsda")}
    state["personality"] = target["personality"]
    diff = sorted(k for k in state if row[k] != state[k])
    if "cfa" in diff and trimmed(bytes.fromhex(row["cfa"])) == trimmed(target["cfa"]):
        diff.remove("cfa")
    if target["types"]:
        diff.append("types")
    return dict(address=target["fde"], length=target["range"], cie=target["cie_va"],
                lsda=target["lsda_va"], observed=state, differences=diff,
                cfa_padding_only="cfa" not in diff and row["cfa"] != state["cfa"])


def evaluate(root, n, im, held, proof, compiler, write):
    from byte_progress import require, compare
    from predict import raw, relas, place
    from verify import operands

    expected = sha(canonical(proof))
    old_json = (root / PREV / "comparison.json").read_bytes()
    old = json.loads(old_json)
    before = (root / PREV / "placed.bin").read_bytes()
    require(old["placed_sha256"] == sha(before) and old["target"]["sha256"] == SHA, "previous evidence")
    by_start = {r["start"]: r for r in old["records"]}
    placed = bytearray()
    records, counts, controls = [], Counter(), Counter()
    for pc, size in sorted(held.items()):
        proposal = proof["plan"][pc]
        row = compiler["bodies"][proposal["role"]]
        source = bytes.fromhex(proposal["prediction"])
        target = n.body(pc)
        fields = relas(row)
        r = by_start[pc]
        offset = r["source_offset"]
        prior = before[offset:offset+size]
        require(r["target_body_sha256"] == sha(target) and r["source_body_sha256"] == sha(prior)
                and r["length"] == size and r["relocations"], "historical record")
        require(all(k in fields for k in r["relocations"]), "unreconciled history")
        old_compare = compare(prior, target, r["relocations"])
        raw_compare = compare(raw(row), target, fields)
        result = compare(source, target, [])
        frame = inspect_frame(im, pc, row)
        require(old_compare["relocation_qualified"] and frame["length"] == size, "historical mismatch")
        instructions = n.disassemble(pc, target)
        observed = {k: v for k, (_, v) in operands(instructions, pc, pc+size).items()}
        require(len(observed) == len(fields), "unexpected address-bearing operand")
        for k, dst in proposal["bindings"].items():
            bad = dict(proposal["bindings"])
            bad[k] = dst + 1
            require(place(row, pc, bad) != target, "field shifted to true destination")
            controls["one_address_shift_rejected"] += 1
        for k in range(size):
            bad = bytearray(source)
            bad[k] ^= 1
            require(not compare(bad, target, [])["raw_equal"], "bitflip")
            controls["one_bitflip_per_byte_rejected"] += 1
        for k in r["relocations"]:
            bad = bytearray(target)
            bad[k["offset"]] ^= 1
            require(compare(prior, bad, r["relocations"])["relocation_qualified"] and
                    not compare(source, bad, [])["raw_equal"], "old field mutation")
            controls["old_mask_would_accept_bitflip"] += 1
        require(place(row, pc+1, proposal["bindings"]) != target, "shifted PC accepted")
        controls["base_address_shift_rejected"] += 1
        counts.update(windows=1, total_bytes=size, relas=len(fields), old_fields=len(r["relocations"]),
                      old_mask_bytes=old_compare["relocation_bytes"], old_raw_equal_bytes=old_compare["raw_equal_bytes"],
                      before_placement_equal_bytes=raw_compare["raw_equal_bytes"], exact=int(result["raw_equal"]),
                      normalized_frames=int(not frame["differences"]), cfa_padding_only=int(frame["cfa_padding_only"]),
                      raw_equal_bytes=result["raw_equal_bytes"], exact_bytes=size*int(result["raw_equal"]),
                      observed_operands=sum(observed.get(k) == v for k, v in proposal["bindings"].items()))
        records.append(dict(id=r["id"], start=pc, end=pc+size, length=size, role=proposal["role"],
                            source_offset=len(placed), source_body_sha256=sha(source), target_body_sha256=sha(target),
                            compiler_body_sha256=sha(raw(row)), old_source_sha256=sha(prior),
                            old_relocations=r["relocations"], old_comparison=old_compare, relocations=[],
                            unplaced=raw_compare, placed=result, frame=frame, observed=observed))
        placed += source
        if not result["raw_equal"] or frame["differences"]:
            print("exception", hex(pc), proposal["role"], "raw differences", result["raw_difference_offsets"],
                  "unwind differences", frame["differences"])
    require(counts["exact"] == counts["normalized_frames"] == len(held) and
            counts["observed_operands"] == counts["relas"] == 249, "placement mismatch")
    print("summary", dict(counts))
    print("controls", dict(controls))
    packet = dict(work_item=KEY, issue="#3910", component="storage", target=old["target"],
                  prediction_sha256=expected, compiler_sha256=sha((HERE / "compiler.json").read_bytes()),
                  prior_sha256={PREV+"comparison.json": sha(old_json), PREV+"placed.bin": sha(before)},
                  summary=dict(counts), controls=dict(controls), records=records, placed_sha256=sha(placed))
    for name, content in (("predictions.json", canonical(proof)), ("placed.bin", bytes(placed)),
                          ("comparison.json", canonical(packet))):
        if write:
            (HERE / name).write_bytes(content)
        else:
            require((HERE / name).read_bytes() == content, "changed output "+name)
        print(name, len(content), sha(content))


if __name__ == "__main__":
    main()
