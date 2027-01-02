"""Replay static #115 placement with both writers and their unwind tables redacted."""

import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def inspect_typed(n, predictions, objects, typed, layout):
    results = {}
    for subject, record in predictions.items():
        width = str(record["order_bytes"])
        profiles = {}
        for mode, group in [("typed", typed[width]), ("layout", layout[width])]:
            require(group["pair"]["body"] == objects["pair96"]["body"], "typed writer body")
            require([r[:3] for r in group["pair"]["fields"]] ==
                    [r[:3] for r in objects["pair96"]["fields"]], "typed operand layout")
            profiles[mode] = {}
            for role in ("plain", "named", "json", "rmp", "snapshot"):
                target = record[role] if role != "snapshot" else n.ref(record["json"], 0x3FD)
                candidate = group[role]
                compiled, observed = body(candidate), n.text(target)
                size_ok = len(compiled) == len(observed)
                mismatches = gaps(candidate, observed) if size_ok else None
                profiles[mode][role] = dict(target=target, compiled_size=len(compiled),
                                            observed_size=len(observed), nonfield_mismatches=mismatches)
                if role in ("plain", "json") or (mode == "layout" and role == "named"):
                    require(size_ok and not mismatches, mode + " " + role)
        results[hex(subject)] = profiles
    return results


def changes(data, reference):
    return [i for i, (a, b) in enumerate(zip(data, reference, strict=True)) if a != b]


def controls(pc, predictions, objects, observed):
    peer = predictions[one(p for p in predictions if p != pc)]
    candidate = objects["pair96"]
    bases = predictions[pc]["bases"]
    failures = {}
    for name, offsets in (("swap_named", [322]), ("swap_json", [928]), ("swap_both", [322, 928])):
        altered = {o: peer["bases"][o] if o in offsets else v for o, v in bases.items()}
        diff = changes(apply(candidate, pc, altered.values()), observed)
        require(diff and all(any(o <= i < o + 4 for o in offsets) for i in diff), name)
        failures[name] = diff
    mismatches = gaps(objects["pair80"], observed)
    require(mismatches > 0, "80-byte stride must not match")
    aliases = {}
    for address in predictions[pc]["alias_records"]:
        if address == bases[1668]:
            continue
        alternate = dict(bases)
        alternate[1668] = address
        aliases[hex(address)] = changes(apply(candidate, pc, alternate.values()), observed)
    require(len(aliases) == 10 and all(aliases.values()), "same source location aliases")
    for off in bases:
        alternate = dict(bases)
        alternate[off] += 1
        require(apply(candidate, pc, alternate.values()) != observed, "unchanged perturbation")
    return dict(swap_differences=failures, duplicate_location_differences=aliases,
                rejected_individual_plus_one=len(bases),
                wrong_stride_nonfield_mismatches=mismatches)


def compare(path, proof, placed, objects):
    # All predicted bytes and links are final before the capture is reopened.
    predictions = proof["predictions"]
    out = []
    with path.open("rb") as stream:
        require(digest(stream.read()) == SHA, "comparison digest")
        elf = ELFFile(stream)
        sections = {}
        for k in (".text", ".eh_frame", ".eh_frame_hdr", ".gcc_except_table"):
            section = elf.get_section_by_name(k)
            sections[k] = section["sh_addr"], section.data()
        base, index = sections[".eh_frame_hdr"]
        frames = {base + p: base + q for p, q in struct.iter_unpack("<ii", index[12:])}
        for pc in PAIRS:
            predictions[pc]["alias_records"] = proof["constants"]["0x684"]["same_pointer_records"]
        for i, pc in enumerate(PAIRS):
            pred = predictions[pc]
            start, text = sections[".text"]
            raw = text[pc - start:pc - start + SIZE]
            source = body(objects["pair96"])
            require(placed[pc] == raw, "predicted function " + hex(pc))
            require(frames[pc] == pred["frame"]["fde"], "adjacent FDE inference")
            for part in ("cie", "fde", "lsda"):
                address = pred["frame"][part]
                expected = bytes.fromhex(pred["frame"][part + "_bytes"])
                anchor, data = sections[".gcc_except_table" if part == "lsda" else ".eh_frame"]
                require(data[address - anchor:address - anchor + len(expected)] == expected,
                        "frame comparison " + part)
            failed = controls(pc, predictions, objects, raw)
            row = dict(id="node115-fp-collection-state-writer-" + format(pc, "x"),
                       start=pc, end=pc + SIZE, source_offset=i * SIZE, source_length=SIZE,
                       target_body_sha256=digest(raw), source_body_sha256=digest(placed[pc]),
                       original_body_sha256=digest(source), equal_before=SIZE - len(changes(raw, source)),
                       equal_after=SIZE, predicted_fields=len(pred["bases"]),
                       outside_fields=SIZE - 4 * len(pred["bases"]), controls=failed)
            out.append(row)
    return out


def check_inputs(work, folder):
    paths = [work / "RE-009-i3910-db-markers" / name for name in ("image.py", "objects.py")]
    probe = work / "RE-009-node115-abci-collection-state-writers" / "probe"
    paths.extend(p for p in sorted(probe.rglob("*")) if p.is_file() and "target" not in p.parts)
    return {str(p.relative_to(work)): digest(p.read_bytes()) for p in paths} | {
        folder.name + "/" + name: digest((folder / name).read_bytes()) for name in ("main.rs", "book.rs")
    }


def encoded(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def run(args):
    root = args.root.resolve()
    path, work = root / "artifacts/node/115/hl-node", root / "research/work-items"
    names = ("objects.json", "typed.json", "layout.json")
    objects, typed, layout = (json.loads((HERE / k).read_text()) for k in names)
    for obj in (objects, typed, layout):
        portable(obj)
    if args.rebuilt:
        for name, archived in zip(names, (objects, typed, layout), strict=True):
            fresh = json.loads((args.rebuilt / name).read_text())
            require(portable(archived) == portable(fresh), "compiler disagreement " + name)
        require((HERE / "links.json").read_bytes() == (args.rebuilt / "links.json").read_bytes(),
                "native link comparison changed")
        print("Matched all three ET_REL captures and 32 probe link edges in the fresh rebuild")
    inputs = check_inputs(work, HERE)
    for value in (0, 0xCC):
        blind = Blind(path, work, objects["pair96"], value)
        proof, placed = predict(blind, objects)
        checked = destinations(blind, objects, typed, proof["predictions"])
        profiles = inspect_typed(blind, proof["predictions"], objects, typed, layout)
        checks = dict(target_sha256=SHA, disjoint=proof, direct=checked, profiles=profiles,
                      inputs_sha256=inputs | blind.inputs)
        blob = b"".join(placed[p] for p in PAIRS)
        current = digest(blob), digest(encoded(checks))
        print(f"Redaction {value:#04x}, two bodies, two FDEs, two LSDAs. Prediction {current[0]}")
        if value:
            require(current == previous, "redaction dependency")
        previous = current
        del blind
    records = compare(path, proof, placed, objects)
    checks["records"] = records
    for file, data in (("placed.bin", blob), ("records.json", encoded(checks))):
        if args.emit:
            (HERE / file).write_bytes(data)
        else:
            require((HERE / file).read_bytes() == data, "replay disagreement " + file)
    for row in records:
        p = proof["predictions"][row["start"]]
        print(f'{row["start"]:#x} order {p["order_bytes"]}, plain {p["plain"]:#x}, '
              f'named {p["named"]:#x}, JSON {p["json"]:#x}, inner MessagePack {p["rmp"]:#x}')
        print(f'  Equal bytes {row["equal_before"]} -> {row["equal_after"]}, '
              f'predicted fields {row["predicted_fields"]}, FDE 84, LSDA 80')
        print("  Alternate choices", row["controls"]["swap_differences"])
        changes = row["controls"]
        print(f'  Rejected {changes["rejected_individual_plus_one"]} individual +1 mutations '
              f'and {len(changes["duplicate_location_differences"])} location aliases. '
              f'Wrong stride differs in {changes["wrong_stride_nonfield_mismatches"]} nonfield bytes')
    print("Verified 3504 writer bytes, 60 operands, 168 FDE bytes, 160 LSDA bytes, 32 shared CIE bytes")
    print("Checked all 54 call sites, 16 local functions and two imported symbols")
    print("No node execution, release-wide placement or new ownership claim")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--root", type=Path, default=HERE.parents[2])
    parser.add_argument("--rebuilt", type=Path)
    parser.add_argument("--emit", action="store_true")
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve() / "research/work-items/RE-009-i3910-db-markers"))
    from elftools.elf.elffile import ELFFile
    from image import SHA, apply, body
    from objects import one, require
    from compiler import digest, portable
    from predict import PAIRS, SIZE, Blind, gaps, predict
    from callees import destinations
    run(args)
