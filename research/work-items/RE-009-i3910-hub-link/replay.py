"""Place the four rust-alloc Storage hubs from disjoint #115 witnesses."""
import argparse
from bisect import bisect_left
from copy import copy
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
import unwind_compare_115 as unwind

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HELD = (0x1d37f40, 0x3577e30, 0x4ce0120, 0x4d0be50)
WITNESSES = {
    "_rjem_malloc": (0x6355830, 194, "002-node115-jemalloc-source-link/linked-code.bin", 50066),
    "_rjem_sdallocx": (0x635de30, 165, "002-node115-jemalloc-source-link/linked-code.bin", 84307),
    "oom": (0x141e251, 19, "001-node115-reserve-growth/linked.bin", 19),
    "panic": (0x1680e60, 18, "002-node115-sysroot-call-link/linked-code.bin", 3304),
    "unwrap": (0x1680c10, 25, "002-node115-sysroot-call-link/linked-code.bin", 3129),
    "cleanup": (0x1680cab, 20, "002-node115-sysroot-call-link/linked-code.bin", 3181),
    "rust_eh_personality": (0x5cad7b0, 1439, "002-node115-std-vtable-link/linked-code.bin", 4788),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def only(seq, why):
    values = set(seq)
    require(len(values) == 1, f"ambiguous {why}: {len(values)} choices")
    return values.pop()


def read(im, section, va, n):
    off = im._offset(section, va)
    require(im._offset(section, va+n-1) == off+n-1, "section bounds")
    return bytes(im.data[off:off+n])


def section(im, name):
    require(name not in (".text", ".eh_frame", ".eh_frame_hdr", ".gcc_except_table"), "whole table")
    s = im.secs[name]
    return read(im, name, s["address"], s["size"])


def redact(im, fill):
    """Discard the held bytes, cached frames, FDE records and search table entries."""
    out = copy(im)
    out._frames = {}
    out.fdes = {pc: f for pc, f in im.fdes.items() if pc not in HELD}
    out.data = bytearray(im.data)
    base = im.secs[".eh_frame_hdr"]["address"]
    starts = sorted(im.fdes)
    for pc in HELD:
        row = im.fdes[pc]
        hdr = base + 12 + 8 * bisect_left(starts, pc)
        for name, a, n in ((".text", pc, 1733), (".eh_frame", row["fde"], 84),
                           (".gcc_except_table", row["lsda"], 88), (".eh_frame_hdr", hdr, 8)):
            off = im._offset(name, a)
            out.data[off:off+n] = bytes([fill]) * n
    return out


def witness(im, pc, size):
    require(all(pc + size <= a or pc >= a + 1733 for a in HELD), "overlap with held body")
    require(pc in im.fdes and im.fdes[pc]["end"] == pc + size, f"witness FDE {pc:#x}")
    return read(im, ".text", pc, size)


def decode(im, pc, size):
    rows = {i.address-pc: i for i in MD.disasm(witness(im, pc, size), pc)}
    require(sum(i.size for i in rows.values()) == size, f"decode {pc:#x}")
    return rows


def call(i):
    require(i.mnemonic == "call" and i.bytes[0] == 0xe8 and i.size == 5, "direct call")
    return i.operands[0].imm


def rip(i):
    require(i.disp_size == 4 and "rip " in i.op_str, "RIP operand")
    return i.address + i.size + i.disp


def dynamic(im):
    rels = list(struct.iter_unpack("<QQq", section(im, ".rela.dyn")))
    linked, common = [], {}
    for key, (va, size, packet, offset) in WITNESSES.items():
        path = f"research/work-items/RE-{packet}"
        raw = (ROOT / path).read_bytes()[offset:offset+size]
        require(raw == witness(im, va, size), f"linked {key}")
        sec = im.secs[".data" if key == "rust_eh_personality" else ".got"]
        common[key] = only((a for a, info, v in rels if info == 8 and v == va
                            and sec["address"] <= a < sec["address"] + sec["size"]), key)
        linked.append(dict(role=key, start=va, path=path, offset=offset, size=size, sha256=digest(raw)))
    names = [s[0] for s in im._symtab(".dynsym", ".dynstr")]
    for key in ("memcpy", "memmove"):
        common[key] = only((a for a, info, v in rels if info & 0xffffffff == 6 and v == 0
                            and names[info >> 32] == key), key)
    slot = only((a for a, info, v in struct.iter_unpack("<QQq", section(im, ".rela.plt"))
                 if info & 0xffffffff == 7 and v == 0 and names[info >> 32] == "_Unwind_Resume"),
                "unwind slot")
    plt = MD.disasm(section(im, ".plt"), im.secs[".plt"]["address"])
    common["_Unwind_Resume"] = only((i.address for i in plt if i.bytes[:2] == b"\xff\x25"
                                     and rip(i) == slot), "unwind stub")
    return common, dict(linked=linked, jump_slot=slot, addresses=common)


def place(template, pc, bindings):
    raw = bytearray.fromhex(template["raw"])
    used = set()
    for field in template["fields"]:
        key, offset = field["role"], field["offset"]
        kind = 2 if key.startswith("data") else 4 if key in (
            "into", "dedup", "option", "_Unwind_Resume") else 9
        require((field["kind"], field["width"], field["addend"]) == (kind, 4, -4), "RELA type")
        require(raw[offset:offset+4] == bytes(4) and used.isdisjoint(range(offset, offset+4)),
                "nonzero or overlapping field")
        used.update(range(offset, offset+4))
        struct.pack_into("<i", raw, offset, bindings[key] - (pc + offset + 4))
    return bytes(raw)


def shapes(im, template):
    """Find all full FDEs that agree outside the compiler's own RELA fields."""
    raw = bytes.fromhex(template["raw"])
    prefix = raw[:template["fields"][0]["offset"]]
    for pc, row in im.fdes.items():
        if row["end"] - pc != len(raw):
            continue
        body = witness(im, pc, len(raw))
        if body.startswith(prefix) and compare(raw, body, template["fields"])["relocation_qualified"]:
            yield pc


def callers(im, templates, common):
    # The 1212-byte builder inlines the collector. Its two out-of-line cleanup
    # calls agree on the same independently generated Vec destructor.
    inputs = [(a, 370, 0xb5, (0x14a, 0x15f)) for a in shapes(im, templates["collector"])]
    require(len(inputs) == 4, "collector census")
    inputs.append((0x38b3ad0, 1212, 0x1d3, (0x404, 0x44a)))
    plan, edges = {}, []
    for start, size, off, cleanup in inputs:
        ins = decode(im, start, size)
        dest = call(ins[off])
        vec = only((call(ins[o]) for o in cleanup), "caller cleanup pair")
        load = decode(im, vec, 240)[0x31]
        require(load.mnemonic == "mov" and load.op_str.startswith("rbp,"), "Vec Arc slot")
        arc = rip(load)
        require(place(templates["vector"], vec, common | {"arc": arc}) == witness(im, vec, 240),
                "complete Vec cleanup")
        slow = int(im.slots[arc], 16)
        require(slow in im.fdes and slow not in HELD, "Arc target")
        require(plan.setdefault(dest, arc) == arc, "caller Arc agreement")
        edges.append(dict(start=start, size=size, bulk_offset=off, destination=dest,
                          cleanup_offsets=cleanup, vector=vec, slot=arc, slow=slow))
    require(tuple(sorted(plan)) == HELD and len(set(plan.values())) == 2, "four caller destinations")
    return plan, edges


def helpers(im, templates, common, arcs):
    pools = {key: sorted(shapes(im, templates[key])) for key in ("dedup", "into", "option")}
    require(all(len(rows) == 4 for rows in pools.values()), "complete helper census")
    families = []
    for start in pools["dedup"]:
        ins = decode(im, start, 90)
        family = dict(dedup=start, into=call(ins[11]), option=call(ins[71]))
        # The two direct edges bind these helpers together. Every member must
        # independently place against the same caller-derived Arc slot.
        for key, addr in family.items():
            require(addr in pools[key], f"helper shape {key}")
        arc = only((slot for slot in set(arcs.values()) if all(
            place(templates[key], a, common | family | {"arc": slot}) ==
            witness(im, a, len(bytes.fromhex(templates[key]["raw"])))
            for key, a in family.items())), "full helper group")
        families.append(family | {"arc": arc})
    for key, pool in pools.items():
        require(sorted(f[key] for f in families) == pool, f"bijection {key}")
    routes = {}
    for pc, arc in arcs.items():
        choices = [f for f in families if f["arc"] == arc]
        require(len(choices) == 2, "second compatible group")
        choices.sort(key=lambda f: abs(f["dedup"] - pc))
        require(all(abs(choices[0][k]-pc) < abs(choices[1][k]-pc) for k in pools),
                "locality must agree independently for all three helpers")
        routes[pc] = choices[0]
    require(len({r["dedup"] for r in routes.values()}) == len(routes), "helper assignment")
    return routes, families


def occurrences(im, section_name, raw):
    blob = section(im, section_name)
    base = im.secs[section_name]["address"]
    pos = 0
    while (pos := blob.find(raw, pos)) >= 0:
        yield base + pos
        pos += 1


def aliases(im, constants):
    out = {}
    for key, row in constants.items():
        candidates = list(occurrences(im, row["section"], bytes.fromhex(row["raw"])))
        if "path" in row:
            path = only(occurrences(im, ".rodata", bytes.fromhex(row["path"])), "compiler path")
            candidates = [a for a in candidates if im.slots.get(a) == hex(path)]
        require(candidates, "compiler constant")
        out[key] = candidates
    return out


def locations(im, pool, starts, index):
    """Require independent, complete agreement above and below the gap."""
    refs = {addr: key for key, addresses in pool.items() for addr in addresses}
    hits, witnesses = [], []
    for side in ((index-1, index-2), (index, index+1)):
        for j in side:
            a = starts[j]
            size = im.fdes[a]["end"] - a
            ins = decode(im, a, size)
            uses = [(o, rip(i)) for o, i in ins.items() if i.mnemonic == "lea" and "rip " in i.op_str]
            values = {refs[va]: va for _, va in uses if va in refs}
            if values.keys() != pool.keys():
                continue
            require(len(uses) == len(values), "unambiguous B-tree neighbor")
            for o, va in uses:
                require(ins[o].op_str.startswith(("rdi,", "rdx,")), "assertion argument")
                if ins[o].op_str.startswith("rdx,"):
                    require(rip(ins[o-7]) == values[f"data{int(refs[va][4:])-7}"],
                            "paired assertion and Location")
            hits.append(values)
            witnesses.append(dict(start=a, size=size, uses=uses))
            break
    require(len(hits) == 2 and hits[0] == hits[1], "two-sided assertion consensus")
    return hits[0], witnesses


def unwind_plan(im, src, pc, common, starts, rank, full):
    """Bracket FDE and LSDA using only the surrounding retained records."""
    left, right = (im.fdes[starts[j]] for j in (rank-1, rank))
    length = 4 + struct.unpack("<I", read(im, ".eh_frame", left["fde"], 4))[0]
    fde = left["fde"] + length
    lsda = left["lsda"] + ((len(im.frame(left["start"])["lsda"]) + 3) & ~3)
    data = bytes.fromhex(src["lsda"])
    frame = bytearray.fromhex(src["fde"]["raw"])
    require(fde + len(frame) == right["fde"] and lsda + len(data) == right["lsda"],
            "both unwind gaps must agree")
    cie = only([left["cie"], right["cie"]], "common CIE")
    c = bytearray.fromhex(src["cie"]["raw"])
    struct.pack_into("<i", c, 19, common[src["personality"]] - (cie+19))
    require(bytes(c) == read(im, ".eh_frame", cie, len(c)), "complete placed Rust CIE")
    struct.pack_into("<I", frame, 4, fde+4-cie)
    struct.pack_into("<i", frame, 8, pc-(fde+8))
    struct.pack_into("<i", frame, 17, lsda-(fde+17))
    base = im.secs[".eh_frame_hdr"]["address"]
    ver, count = struct.unpack("<4s4xI", read(im, ".eh_frame_hdr", base, 12))
    require(ver == b"\x01\x1b\x03\x3b" and count == len(full), "data-relative search table")
    hdr = base + 12 + 8 * bisect_left(full, pc)
    search = struct.pack("<ii", pc-base, fde-base)
    metadata = dict(fde=(".eh_frame", fde, bytes(frame)),
                    lsda=(".gcc_except_table", lsda, data),
                    header=(".eh_frame_hdr", hdr, search))
    return metadata, dict(left=left, right=right, cie=cie, cie_sha256=digest(c))


def predict(im, src):
    templates = src["templates"]
    common, dynamic_log = dynamic(im)
    arcs, edges = callers(im, templates, common)
    routes, families = helpers(im, templates, common, arcs)
    starts = sorted(im.fdes)
    full = sorted(set(starts) | set(arcs))
    pool = aliases(im, src["constants"])
    bodies, frames, rows = {}, {}, []
    for pc in sorted(arcs):
        index = bisect_left(starts, pc)
        loc, uses = locations(im, pool, starts, index)
        bindings = common | routes[pc] | loc
        bodies[pc] = place(templates["bulk"], pc, bindings)
        frames[pc], neighbors = unwind_plan(im, src["frame"], pc, common, starts, index, full)
        rows.append(dict(start=pc, bindings=bindings, locations=uses, unwind=neighbors))
    info = dict(dynamic=dynamic_log, callers=edges, families=families, aliases=pool, plans=rows)
    return bodies, frames, info


def historical():
    # This function is only called after every placed text and metadata byte
    # has been frozen. Neither these captures nor the live registry is input.
    rows = {}
    for wave in (3, 4):
        folder = f"research/work-items/RE-009-i3910-storage-relocations-wave{wave}"
        path = ROOT / folder
        data = (path / "placed.bin").read_bytes()
        for r in json.loads((path / "comparison.json").read_text())["records"]:
            pc = r["start"]
            if pc not in HELD:
                continue
            offset = r["source_offset"]
            body = data[offset:offset + 1733]
            require(pc not in rows and r["end"] == pc + 1733, "old window bounds")
            require(digest(body) == r["source_body_sha256"], "old source identity")
            rows[pc] = (body, r["relocations"], dict(id=r["id"], path=folder + "/placed.bin",
                                                    offset=offset, sha256=digest(body)))
    require(tuple(sorted(rows)) == HELD, "old census")
    return rows


def reject(fn, why):
    try:
        fn()
    except ValueError as e:
        require(why in str(e), f"unexpected control failure {e}")
        return
    raise ValueError(f"accepted negative control {why}")


def control_inputs(im, src, info):
    """A corrupted helper, caller or frame gap must fail at its own guard."""
    t = src["templates"]
    common = info["dynamic"]["addresses"]
    arcs = {row["start"]: row["bindings"]["arc"] for row in info["plans"]}
    edge = info["callers"][0]
    helper = info["families"][0]
    offsets = []
    for sa, off, run, expected in (
        (edge["start"], edge["cleanup_offsets"][0]+1,
         lambda: callers(im, t, common), "caller cleanup pair"),
        (helper["dedup"], 12, lambda: helpers(im, t, common, arcs), "helper shape"),
    ):
        pos = im._offset(".text", sa + off)
        im.data[pos] ^= 1
        try:
            reject(run, expected)
        finally:
            im.data[pos] ^= 1
        offsets.append(sa+off)
    pc = edge["destination"]
    starts = sorted(im.fdes)
    j = bisect_left(starts, pc)
    right = im.fdes[starts[j]] = im.fdes[starts[j]].copy()
    for field in ("fde", "lsda"):
        right[field] += 4
        try:
            reject(lambda: unwind_plan(im, src["frame"], pc, common, starts, j,
                                       sorted(starts + list(arcs))), "unwind gaps")
        finally:
            right[field] -= 4
    reject(lambda: witness(im, pc, 1733), "overlap with held body")
    return dict(corrupt_edges=offsets, gap_shift=4, rejected_gaps=["fde", "lsda"],
                rejected_held_witness=pc)


def byte_flips(raw, expected):
    damaged = bytearray(raw)
    for i in range(len(raw)):
        damaged[i] ^= 1
        require(damaged != expected, f"accepted byte flip {i}")
        damaged[i] ^= 1
    return len(raw)


def controls(pc, target, row, info, template, prior_mask):
    bindings = row["bindings"]
    fields = template["fields"]
    for change in (dict(width=8), dict(addend=0), dict(kind=4)):
        bad = dict(template, fields=[fields[0] | change] + fields[1:])
        reject(lambda: place(bad, pc, bindings), "RELA type")
    alternatives = []
    for family in info["families"]:
        if family["dedup"] != bindings["dedup"]:
            alternatives.append(("helper_group", family))
    other = only((f["arc"] for f in info["families"] if f["arc"] != bindings["arc"]), "other Arc")
    alternatives.append(("arc_only", {"arc": other}))
    for key, pool in info["aliases"].items():
        alternatives.extend(("constant_alias", {key: va}) for va in pool if va != bindings[key])
    log = []
    for reason, replacement in alternatives:
        alt = place(template, pc, bindings | replacement)
        result = compare(alt, target, prior_mask)
        require(not result["raw_equal"] and result["relocation_qualified"], "false positive control")
        log.append(dict(reason=reason, replace=replacement, differences=result["raw_difference_offsets"]))
    require(not compare(bytes([target[0] ^ 1]) + target[1:], target, fields)["relocation_qualified"],
            "ordinary opcode damage")
    return dict(masked_false_positives=log, invalid_rela_rejected=["width", "addend", "kind"],
                opcode_damage_rejected=True)


def compare_all(im, src, prediction):
    bodies, frames, info = prediction
    bulk = src["templates"]["bulk"]
    original = bytes.fromhex(bulk["raw"])
    require(len(bulk["fields"]) == 35, "complete compiler field count")
    prior = historical()
    code, metadata = bytearray(), bytearray()
    rows, data = [], []
    for row in info["plans"]:
        pc = row["start"]
        placed = bodies[pc]
        old, mask, previous = prior[pc]
        target = read(im, ".text", pc, len(placed))
        require(im.fdes[pc]["end"] == pc + len(placed) and len(placed) == 1733, "complete body")
        before = compare(original, target, bulk["fields"])
        compiled = {(r["offset"], r["kind"], r["addend"]) for r in bulk["fields"]}
        require(all((r["offset"], r["kind"], r["addend"]) in compiled for r in mask),
                "old mask disagrees with fresh compiler fields")
        historical_result = compare(old, target, mask)
        after = compare(placed, target, [])
        require(before["relocation_qualified"] and before["relocation_bytes"] == 140, "compiler mask")
        require(historical_result["relocation_qualified"] and historical_result["relocation_bytes"] == 56,
                "prior mask")
        require(after["raw_equal"], f"raw placement failed at {pc:#x}")
        require(im.fdes[pc]["fde"] == frames[pc]["fde"][1] and
                im.fdes[pc]["lsda"] == frames[pc]["lsda"][1], "unwind destinations")
        frame = im.frame(pc)
        require([list(s) for s in frame["sites"]] == src["frame"]["sites"] and
                frame["personality"] == src["frame"]["personality"], "LSDA and personality")
        test = controls(pc, target, row, info, bulk, mask)
        rows.append(dict(start=pc, end=pc+len(placed), source_offset=len(code),
                         placed_sha256=digest(placed), target_body_sha256=digest(target),
                         unplaced=before, prior=previous | dict(mask=mask, comparison=historical_result),
                         placed=after, relocations=[], rejected_byte_flips=byte_flips(placed, target),
                         controls=test))
        code.extend(placed)
        for key, (section_name, address, raw) in frames[pc].items():
            expected = read(im, section_name, address, len(raw))
            result = compare(raw, expected, [])
            require(result["raw_equal"], f"unwind mismatch {key} at {pc:#x}")
            data.append(dict(pc=pc, key=key, section=section_name, address=address, size=len(raw),
                             source_offset=len(metadata), sha256=digest(raw), comparison=result,
                             rejected_byte_flips=byte_flips(raw, expected)))
            metadata.extend(raw)
        print(f"{pc:#x}  unlinked {before['raw_equal_bytes']}  prior {historical_result['raw_equal_bytes']}"
              f"  placed {after['raw_equal_bytes']} / 1733  metadata 180 / 180"
              f"  rejected prior-mask alternatives {len(test['masked_false_positives'])}")
    return rows, data, bytes(code), bytes(metadata)


def main(record=False):
    src_raw = (HERE / "compiler.json").read_bytes()
    src = json.loads(src_raw)
    require(src["probe_sha256"] == digest((HERE / "probe.rs").read_bytes()) and
            src["harness_sha256"] == digest((ROOT / src["harness"]).read_bytes()), "source identity")
    im = unwind.load_target()
    require(digest(im.data) == SHA, "sole node #115")
    print("node #115", SHA)
    first = predict(redact(im, 0x55), src)
    other = redact(im, 0xaa)
    require(first == predict(other, src), "prediction changed with redaction")
    print("all four bodies, FDEs, LSDAs and header entries redacted together, both fills agree")
    negatives = control_inputs(other, src, first[2])
    rows, data, code, metadata = compare_all(im, src, first)
    doc = dict(target="node115", sha256=SHA, compiler_sha256=digest(src_raw), fills=[85, 170],
               inference=first[2], rejected_inputs=negatives, records=rows, data=data)
    files = {"comparison.json": json.dumps(doc, indent=2, sort_keys=True).encode()+b"\n",
             "placed.bin": code, "frames.bin": metadata}
    for name, raw in files.items():
        path = HERE / name
        if record:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, f"{name} drift")
        print(name, len(raw), digest(raw))
    print("raw bytes", len(code), "metadata", len(metadata),
          "byte flips rejected", sum(row["rejected_byte_flips"] for row in rows+data))
    print("rejected invalid caller and helper edges, FDE and LSDA gap shifts, held-body witness,")
    print("malformed RELA fields, opcode corruption, alternate cleanup groups, Arc slots and aliases")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", action="store_true")
    main(parser.parse_args().record)
