"""Replay Storage DB markers on node #115, including two ownership corrections."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

from bindings import predict
from image import HUB, IP, READER, RMP, SHA, WINDOWS, Image, apply, body
from objects import canonical, extract, require

HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def formatted(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def prior(root, wave, off, size):
    if wave == 3:
        file = "RE-009-i3910-storage-relocations-wave3/placed.bin"
    else:
        file = f"RE-001-node115-first-party-wave{wave}-consolidation/bodies.bin"
    raw = (root / "research/work-items" / file).read_bytes()[off:off + size]
    require(len(raw) == size, "prior evidence extent")
    return raw, file


def imports(n, obj):
    # Fixed external roles from the pinned byte-window snapshot. Retain the
    # record identities and verify their disjoint target FDEs, even when the
    # live registry has since been sharded differently.
    anchors = json.loads((HERE / "anchors.json").read_bytes())
    for rec in anchors.values():
        target = n.text(rec["start"])
        require(rec["end"] == rec["start"] + len(target) and
                rec["target_body_sha256"] == sha(target), "anchor " + rec["id"])
    for key, off, dest, fragment in [
        ("hub", 32, 0x5C842E0, "Timespec3now"),
        ("hub", 93, 0x5C8F4C0, "DirBuilder7__create"),
        ("hub", 334, 0x141E3A0, "format_inner"),
        ("hub", 385, 0x635DE30, "_rjem_sdallocx"),
        ("hub", 453, 0x5C84210, "sub_timespec"),
        ("hub", 602, 0x1680C30, "result13unwrap_failed"),
        ("hub", 707, 0x5C87D50, "Once4call"),
        ("hub", 725, 0x1680C10, "option13unwrap_failed"),
        ("hub", 810, 0x1680CAB, "panic_in_cleanup"),
        ("shard", 32, 0x167FA70, "Formatter3pad"),
        ("reader", 72, 0x1680500, "fmt5write"),
        ("join", 8, 0x14566A0, "ErrorImpl$GT$5debug"),
        ("rmp_io", 5, 0x5CA7EA0, "repr_bitpacked4Repr"),
        ("ip_callback", 5, 0x16885F0, "Ipv4Addr"),
        ("u64", 239, 0x167E9D0, "pad_integral"),
        ("from_rocks", 17, 0x5C8AFB0, "Backtrace7capture"),
    ]:
        name = next(s for o, _, _, s in obj[key]["fields"] if o == off)
        require(fragment in name and fragment in anchors[hex(dest)]["label"], "role " + fragment)
    return len(anchors)


def instructions(n, pc, raw, fields):
    found, log = {}, []
    for ins in n.cs.disasm(raw, pc):
        log.append(f"{ins.address:#010x} {ins.bytes.hex():<27} {ins.mnemonic} {ins.op_str}".rstrip())
        if ins.mnemonic == "call" and ins.bytes[0] == 0xE8:
            found[ins.address + ins.imm_offset - pc] = ins.operands[0].imm
        if any(o.type == capstone.CS_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP for o in ins.operands):
            require(ins.disp_size == 4, "RIP displacement")
            found[ins.address + ins.disp_offset - pc] = ins.address + ins.size + ins.disp
    require(ins.address + ins.size == pc + len(raw), "instruction coverage")
    require(found == {r["offset"]: r["effective_address"] for r in fields}, "all PC-relative fields")
    return log


def controls(n, obj, pc, bases, target, bound, left, audit, compare):
    # Changing the link map must invalidate exact placement at every field.
    for i in range(len(bases)):
        bad = list(bases)
        bad[i] += 1
        require(apply(obj, pc, bad) != target, "shifted relocation")
    require(apply(obj, pc + 1, bases) != target, "shifted PC")
    masked = {i for r in left for i in range(r["offset"], r["offset"] + 4)}
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(compare(bound, bad, left)["relocation_qualified"] == (i in masked),
                "unexpected mask at " + hex(i))
    try:
        compare(bound, target[:-1], left)
    except ValueError:
        pass
    else:
        raise ValueError("accepted truncated comparison")
    # Mutate object unwind programs before the actual relocation/comparison.
    # Exclude fields rewritten during placement, including the FDE length.
    negatives = 0
    overwritten = {"fde": set(range(12)), "cie": set(), "lsda": set()}
    if obj["lsda"]:
        overwritten["fde"].update(range(17, 21))
        overwritten["cie"].update(range(19, 23))
    for key, skip in overwritten.items():
        for i in range(len(obj[key]) // 2):
            if i in skip:
                continue
            bad = bytearray.fromhex(obj[key])
            bad[i] ^= 1
            try:
                n.exceptions(pc, dict(obj, **{key: bad.hex()}))
            except ValueError:
                negatives += 1
            else:
                raise ValueError(f"accepted {key} mutation at {i}")
    alternatives = {}
    if pc == HUB:
        alternatives = {"other_directory": (3, 0x15EBBA0), "other_location": (19, bases[23])}
    elif pc == READER:
        alternatives = {"substitute_decode_for_rocks": (10, bases[4]), "wrong_join": (7, bases[4])}
    elif pc in RMP:
        alternatives = {"other_marker": (1, next(int(q, 16) for q in audit["markers"] if int(q, 16) != bases[1])),
                        "other_io": (3, next(int(q, 16) for q in audit["io_candidates"] if int(q, 16) != bases[3]))}
    elif pc == IP:
        alternatives = {"nearest_ipv4": (0, 0x50D8C80), "directory": (0, 0x1696D50)}
    failures = {}
    for key, (index, dest) in alternatives.items():
        bad = list(bases)
        bad[index] = dest
        diff = [i for i, (x, y) in enumerate(zip(apply(obj, pc, bad), target)) if x != y]
        require(diff, "accepted " + key)
        failures[key] = dict(base=hex(dest), differences=diff)
    return dict(shifts=len(bases), flips=len(target), masked_flips=len(masked),
                unwind_flips=negatives, rejected=failures)


def run(root, obj):
    sys.path.insert(0, str(root / "tools"))
    from byte_progress import compare

    path = root / "artifacts/node/115/hl-node"
    with path.open("rb") as stream:
        n = Image(stream)
    anchor_count = imports(n, obj)
    bases, audit = predict(n, obj)
    full, placed, unwind, rows = {}, {}, {}, {}
    for pc, (key, size, _, _) in WINDOWS.items():
        probe = obj[key]
        require(len(body(probe)) == size, "probe size")
        fields = []
        for (off, kind, add, name), address in zip(probe["fields"], bases[pc], strict=True):
            # Multiple identical marker literals and I/O callbacks. The
            # pairing predictor is recorded but does not remove these masks.
            conditional = pc in RMP and off in (0x4C, 0x96, 0xFC)
            rec = dict(offset=off, type=kind, addend=add, symbol=name, base=address,
                       effective_address=address + add + 4, conditional=conditional)
            if kind == 9:
                rec["dynamic"] = n.dyn[address]
            fields.append(rec)
        rows[pc] = fields
        full[pc] = apply(probe, pc, bases[pc])
        placed[pc] = apply(probe, pc, [pc + r["offset"] - r["addend"] if r["conditional"]
                                       else r["base"] for r in fields])
        unwind[pc] = n.exceptions(pc, probe)
    print("target", SHA, "disjoint anchors", anchor_count)
    print("predicted text", sha(b"".join(full.values())), "before comparison")
    # Only now open the nine unredacted bodies.
    with path.open("rb") as stream:
        require(sha(stream.read()) == SHA, "capture changed")
        sec = ELFFile(stream).get_section_by_name(".text")
        text, start = sec.data(), sec["sh_addr"]
    output, records, disasm = bytearray(), [], []
    for pc, (key, size, wave, off) in WINDOWS.items():
        target, source = text[pc - start:pc - start + size], body(obj[key])
        require(full[pc] == target, "candidate mismatch " + hex(pc))
        fields = rows[pc]
        left = [{k: r[k] for k in ("offset", "type", "addend", "symbol")} for r in fields if r["conditional"]]
        raw, bound = compare(source, target, fields), compare(placed[pc], target, left)
        require(raw["relocation_qualified"] and bound["relocation_qualified"], "non-relocation bytes")
        prev, path = prior(root, wave, off, size)
        prev_fields = fields
        if pc == IP:
            require(prev == source[:52] + placed[pc][52:56] + source[56:], "wave 3 placement")
            prev_fields = fields[:-1]
        else:
            require(prev == source, "prior source mismatch")
        prior_cmp = compare(prev, target, prev_fields)
        lines = instructions(n, pc, target, fields)
        disasm.extend(lines + [""])
        checks = controls(n, obj[key], pc, bases[pc], target, placed[pc], left, audit, compare)
        records.append(dict(start=pc, end=pc + size, role=key, instructions=len(lines),
                            source_offset=len(output), source_body_sha256=sha(placed[pc]),
                            raw_source_sha256=sha(source), target_body_sha256=sha(target),
                            raw=raw, placed=bound, operands=fields, relocations=left, controls=checks,
                            prior=dict(path=path, offset=off, sha256=sha(prev), comparison=prior_cmp),
                            candidate_sha256=sha(full[pc]), candidate=compare(full[pc], target, []),
                            unwind=unwind[pc]))
        output.extend(placed[pc])
        print(hex(pc), key, "n", size, "raw", raw["raw_equal_bytes"], "prior", prior_cmp["raw_equal_bytes"],
              "placed", bound["raw_equal_bytes"], "masked", [hex(r["offset"]) for r in left],
              "candidate", size, "CFI", len(unwind[pc]["fde_bytes"]) // 2,
              "LSDA", len(unwind[pc]["lsda_bytes"]) // 2)
    print("totals", len(output), *(f"{k}={sum(r[k]['raw_equal_bytes'] for r in records)}"
                                 for k in ("raw", "placed", "candidate")))
    print("unplaced fields", sum(len(r["relocations"]) for r in records),
          "offset shifts", sum(r["controls"]["shifts"] for r in records))
    print("text flips", sum(r["controls"]["flips"] for r in records),
          "within residual masks", sum(r["controls"]["masked_flips"] for r in records),
          "unwind mutations rejected", sum(r["controls"]["unwind_flips"] for r in records))
    return {"records.json": formatted(dict(target_sha256=SHA, records=records)),
            "placed.bin": bytes(output), "witnesses.json": formatted(audit),
            "disassembly.log": ("\n".join(disasm)).encode()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=HERE.parents[2], type=Path)
    parser.add_argument("--build", type=Path, help="compare a fresh build with objects.json")
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    print(platform.python_version(), "pyelftools", elftools.__version__, "capstone", capstone.__version__)
    if args.save:
        require(args.build, "saving requires --build")
        objects = extract(args.build)
        (HERE / "objects.json").write_bytes(formatted(objects))
    else:
        objects = json.loads((HERE / "objects.json").read_bytes())
        if args.build:
            require(canonical(extract(args.build)) == canonical(objects), "fresh object mismatch")
    for name, data in run(args.root, objects).items():
        if args.save:
            (HERE / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name)
    print("PASS")


if __name__ == "__main__":
    main()
