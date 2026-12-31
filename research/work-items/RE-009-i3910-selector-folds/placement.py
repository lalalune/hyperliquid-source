"""Independent placement of RE-009 #3910's three Rayon collectors, Linux x86-64 #115."""
import argparse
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
PRIOR = "RE-009-i3910-storage-dec24-par-collect"
# Used to remove complete comparison extents, and to check the caller-derived addresses.
HIDDEN = {0x231e880: 779, 0x231eb90: 913, 0x231ef30: 779}
PATH = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/iter/traits/accum.rs"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True

# Disjoint raw-equal bodies in prior RE-002-node115-*/linked-code.bin packets.
# (FDE start, size, packet suffix, file offset)
ANCHORS = {
    "worker": (0x5bbd780, 17, "rayon-link", 7156),
    "registry": (0x5bbc210, 242, "rayon-link", 1700),
    "free": (0x635de30, 165, "jemalloc-source-link", 84307),
    "overflow": (0x1681da0, 25, "p256-keccak-sha2-link", 0),
    "cleanup": (0x1680cab, 20, "sysroot-call-link", 3181),
    "reserve": (0x231e050, 142, "sort-reverse-link", 2354),
    "vec48": (0x22c3850, 360, "hashbrown-collections-vec-link", 3282),
    "vec80": (0x22c9290, 377, "hashbrown-collections-vec-link", 13054),
}


def one(items, role):
    items = list(items)
    require(len(items) == 1, f"expected one {role}, found {len(items)}")
    return items[0]


def hide(im, poison):
    # Give prediction a separate buffer, with all three collectors removed at once.
    out = copy(im)
    out.data = bytearray(im.data)
    for va, n in HIDDEN.items():
        require(im.fdes[va]["end"] == va+n, "collector FDE")
        start = im._offset(".text", va)
        out.data[start:start+n] = bytes([poison])*n
    return out


def outside(va, end):
    return all(end <= start or va >= start+n for start, n in HIDDEN.items())


def witness(im, va, n):
    require(outside(va, va+n) and im.fdes[va]["end"] == va+n, f"disjoint FDE at {va:#x}")
    return bytes(im.body(va, n))


def decode(code, va):
    items = {i.address-va: i for i in MD.disasm(code, va)}
    require(sum(i.size for i in items.values()) == len(code), f"incomplete decode at {va:#x}")
    return items


def direct(ins, offset):
    i = ins[offset]
    require(i.mnemonic == "call" and i.bytes[0] == 0xe8, "direct edge")
    return i.operands[0].imm


def rip(i):
    require(i.disp_size == 4 and "rip +" in i.op_str, "RIP-relative witness")
    return i.address+i.size+i.disp


def section(im, name):
    s = im.secs[name]
    require(name != ".text", "use disjoint FDE reader for text")
    return im.data[s["offset"]:s["offset"]+s["size"]]


def within(im, name, at):
    s = im.secs[name]
    return s["address"] <= at < s["address"] + s["size"]


def dynamic(im, anchors):
    names = [name for name, _, _ in im._symtab(".dynsym", ".dynstr")]
    rels = list(struct.iter_unpack("<QQq", section(im, ".rela.dyn")))
    jumps = struct.iter_unpack("<QQq", section(im, ".rela.plt"))

    def external(rows, kind, name):
        return one((slot for slot, info, add in rows if info & 0xffffffff == kind
                    and add == 0 and names[info >> 32] == name), name)

    slots = {"copy": external(rels, 6, "memcpy")}
    require(within(im, ".got", slots["copy"]), "memcpy GOT")
    for role in ("registry", "overflow", "cleanup", "free"):
        slots[role] = one((slot for slot, info, add in rels if info == 8
                           and add == anchors[role] and within(im, ".got", slot)), role)
    jump = external(jumps, 7, "_Unwind_Resume")
    plt = im.secs[".plt"]["address"]
    ins = MD.disasm(bytes(section(im, ".plt")), plt)
    slots["resume"] = one((i.address for i in ins if i.bytes[:2] == b"\xff\x25"
                           and rip(i) == jump), "_Unwind_Resume PLT")
    return slots, jump


def locations(im):
    # Enumerate every copy. Path and line alone do not disambiguate the operand.
    ro = section(im, ".rodata")
    names = set()
    index = ro.find(PATH)
    while index != -1:
        names.add(hex(im.secs[".rodata"]["address"]+index))
        index = ro.find(PATH, index+1)
    raw = struct.pack("<QQII", 0, len(PATH), 204, 1)
    found = []
    for at, sym in im.slots.items():
        if sym in names and within(im, ".data.rel.ro", at):
            pos = im._offset(".data.rel.ro", at)
            if im.data[pos:pos+24] == raw:
                found.append(at)
    return sorted(found)


def neighbors(im, common):
    # Collectors in the same region, on opposite sides of the hidden extents.
    found = []
    for va, n, start, free, cp, reserve, cleanup in [
        (0x231e120, 757, 0x98, 0xe9, 0x193, (0x1db, 0x271), 0x2ef),
        (0x231f240, 913, 0xf8, 0x144, 0x1f8, (0x241, 0x320), 0x38b),
    ]:
        ins = decode(witness(im, va, n), va)
        require(ins[start].mnemonic == "lea" and ins[start].op_str.startswith("rdi, ")
                and rip(ins[start+7]) == common["overflow"], "Location used for sum overflow")
        require(rip(ins[free]) == common["free"] and rip(ins[cp]) == common["copy"]
                and rip(ins[cleanup]) == common["cleanup"], "allocation and unwind slots")
        require(all(direct(ins, i) == common["reserve"] for i in reserve), "reserve witness")
        if n == 913:
            require(direct(ins, 0x56) == common["worker"]
                    and rip(ins[0x6b]) == common["registry"], "Rayon worker/registry")
        found.append((va+start, rip(ins[start])))
    candidates = locations(im)
    location = one(set(dest for _, dest in found), "shared Location")
    require(location in candidates, "overflow Location contents")
    return location, dict(references=found, candidates=candidates)


def vec_drops(im, anchors):
    # SpecFromIter's reserve-error landing pads own vectors of the same two strides.
    result = {}
    for row, reserve, site, scale, scale_op in [
        (80, 0x123, 0x166, 0x12d, "rdi, [r14 + r14*4]"),
        (48, 0x118, 0x155, 0xa2, "rsi, [rax + rax*2]"),
    ]:
        va, n, _, _ = ANCHORS[f"vec{row}"]
        ins = decode(witness(im, va, n), va)
        shift = ins[0x131 if row == 80 else 0x9e]
        require(ins[scale].mnemonic == "lea" and ins[scale].op_str == scale_op
                and shift.mnemonic == "shl" and shift.op_str.endswith(", 4"), "Vec scale")
        require(direct(ins, reserve) == anchors["reserve"], "Vec reserve")
        result[row] = direct(ins, site)
    return result


def bridge_candidates(im, row):
    large = row == 80
    n, site, fold_n, worker, cleanup = ((793, 0xbd, 790, 0xfe, 0x2b3) if large
                                       else (978, 0xae, 552, 0x116, 0x3bf))
    for va, f in im.fdes.items():
        if f["end"]-va != n or not outside(va, va+n):
            continue
        code = witness(im, va, n)
        if any(code[k] != 0xe8 for k in (site, worker, cleanup)):
            continue
        ins = decode(code, va)
        if not all(k in ins for k in (site, worker, cleanup)):
            continue
        fold = direct(ins, site)
        if fold not in im.fdes or im.fdes[fold]["end"] != fold+fold_n:
            continue
        body = decode(witness(im, fold, fold_n), fold)
        reg, step, load = ("r13", 0x66, 0xa0) if large else ("r14", 0x50, 0x82)
        if not (body[step].mnemonic == "add" and body[step].op_str == reg+", 0x60"
                and body[load].mnemonic == "movups"
                and body[load].op_str == f"xmm0, xmmword ptr [{reg} + 0x48]"):
            continue
        state = None
        if large:
            state = body[0x40].disp
            for pos, dest, delta in [(0x40, "rdi", 0), (0xc0, "rax", 8),
                                     (0xcc, "rbx", 16), (0x190, "rsi", -0xf8)]:
                i = body[pos]
                require(i.op_str.startswith(dest+", ") and "[r14 +" in i.op_str
                        and i.disp == state+delta, "L4 state layout")
        yield dict(bridge=va, fold=fold, state=state, worker=direct(ins, worker),
                   list_drop=direct(ins, cleanup))


def translation(callers, pool):
    # Both snapshots use the same state layout at different base addresses.
    # Only accept a single translation mapping the whole pair, in either order.
    books = {c["books"] for c in callers.values() if c["row"] == 80}
    states = {c["state"] for c in pool}
    require(len(books) == len(states) == 2, "two distinct L4 state offsets")
    shifts = {book-base for base in states for book in books}
    return one((d for d in shifts if {s+d for s in states} == books), "L4 translation")


def match_bridge(candidates, books, delta):
    return one((c for c in candidates if books is None or c["state"]+delta == books),
               "bridge for caller layout")


def parents(im):
    # Probe names only label the two identical L4 bodies. The caller's state offset
    # selects the corresponding bridge, independently of the probe symbol hash.
    result = {}
    for label, va in (("build_b", 0x273bd20), ("build_a", 0x273bb10)):
        ins = decode(witness(im, va, 521), va)
        i = ins[0xa7]
        require(i.mnemonic == "movups" and "[rsi +" in i.op_str, "snapshot rows")
        result[label] = dict(start=direct(ins, 0xcd), site=va+0xcd, row=80, books=i.disp)
    dex = decode(witness(im, 0x2bdf210, 94), 0x2bdf210)
    require([dex[k].disp for k in (8, 0xf, 0x16, 0x35)] == [0x670, 0x7c0, 0xb9a, 0x970],
            "dex state")
    va = direct(dex, 0x50)
    ins = decode(witness(im, va, 314), va)
    result["collect_rows"] = dict(start=direct(ins, 0x23), site=va+0x23, row=48, books=None)
    require({info["start"] for info in result.values()} == HIDDEN.keys(), "collector callers")
    return result


def resolve(im):
    anchors = {}
    linked = []
    for role, (va, n, packet, off) in ANCHORS.items():
        path = f"research/work-items/RE-002-node115-{packet}/linked-code.bin"
        anchor = (ROOT / path).read_bytes()[off:off+n]
        require(anchor == witness(im, va, n), f"linked {role}")
        anchors[role] = va
        linked.append(dict(role=role, path=path, offset=off, start=va, size=n, sha256=digest(anchor)))
    dyn, jump = dynamic(im, anchors)
    common = dyn | {k: anchors[k] for k in ("worker", "reserve")}
    common["location"], loc = neighbors(im, common)
    drops = vec_drops(im, anchors)
    pools = {r: list(bridge_candidates(im, r)) for r in (48, 80)}
    callers = parents(im)
    delta = translation(callers, pools[80])
    for info in callers.values():
        row = info["row"]
        binding = match_bridge(pools[row], info["books"], delta)
        require(binding["worker"] == common["worker"], "bridge worker")
        vec, linked_list = drops[row], binding["list_drop"]
        if row == 80:
            vec_ins = decode(witness(im, vec, 100), vec)
            list_ins = decode(witness(im, linked_list, 227), linked_list)
            require(direct(vec_ins, 0x13) == direct(list_ins, 0x74), "common element destructor")
        else:
            vec_ins = decode(witness(im, vec, 128), vec)
            list_ins = decode(witness(im, linked_list, 241), linked_list)
            for ins, step, scale in ((vec_ins, 0x30, 0x47), (list_ins, 0xa0, 0xb5)):
                require(ins[step].mnemonic == "add" and ins[step].op_str.endswith(", 0x30")
                        and ins[scale].mnemonic == "shl" and ins[scale].op_str == "rsi, 4",
                        "48-byte rows of 16-byte pairs")
        info.update(binding, vec_drop=vec)
    require(len({c["bridge"] for c in callers.values()}) == 3, "distinct bridge assignments")
    return dict(callers=callers, l4_translation=delta, common=common, jump_slot=jump,
                location=loc, linked=linked)


def role(field):
    name = field["symbol"]
    choices = {
        "registry": (9, "registry15global_registry"),
        "worker": (4, "FnOnce9call_once"),
        "free": (9, "_rjem_sdallocx" if name != "_rjem_je_sdallocx" else name),
        "overflow": (9, "panic_const_add_overflow"),
        "cleanup": (9, "panic_in_cleanup"),
        "copy": (9, "memcpy"),
        "resume": (4, "_Unwind_Resume"),
        "reserve": (4, "reserve21do_reserve_and_handle"),
        "location": (2, "section" if name == "section" else ".data.rel.ro..Lalloc_"),
        "bridge": (4, "bridge_producer_consumer6helper"),
        "list_drop": (4, "linked_list..LinkedList"),
        "vec_drop": (4, "drop_in_place$LT$alloc..vec..Vec$LT$"),
    }
    return one((key for key, (kind, symbol) in choices.items() if symbol in name
                and field["kind"] == kind), "relocation role")


def put_fields(src, fields, va, destinations):
    require(len(src) == HIDDEN[va] and len(fields) == 18, "function extent and RELA count")
    buf = bytearray(src)
    prev, placed = 0, []
    for f in fields:
        key = role(f)
        offset = f["offset"]
        require((f["width"], f["addend"]) == (4, -4) and offset >= prev
                and src[offset:offset+4] == bytes(4), "object field")
        dest = destinations[key]
        displacement = dest + f["addend"] - (va+offset)
        struct.pack_into("<i", buf, offset, displacement)
        placed.append(dict(offset=offset, role=key, destination=dest, displacement=displacement))
        prev = offset+4
    require({f["role"] for f in placed} == set(destinations), "complete role set")
    return bytes(buf), placed


def predict(im, raw, objects):
    witnesses = resolve(im)
    out, rows = bytearray(), []
    for obj in objects:
        which = one((name for name in witnesses["callers"] if name in obj["caller"]), "source caller")
        info = witnesses["callers"][which]
        va = info["start"]
        offset = obj["source_offset"]
        src = raw[offset:offset+HIDDEN[va]]
        require(offset == len(out) and digest(src) == obj["source_body_sha256"], "Rust input")
        destinations = witnesses["common"] | {k: info[k] for k in ("bridge", "list_drop", "vec_drop")}
        body, fields = put_fields(src, obj["relocations"], va, destinations)
        rows.append(dict(start=va, end=va+len(src), source_offset=offset, caller=which,
                         placed_sha256=digest(body), fields=fields))
        out.extend(body)
    require([r["start"] for r in rows] == list(HIDDEN) and len(out) == len(raw), "collector set")
    return bytes(out), rows, witnesses


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError(f"negative control accepted by {fn.__name__}")


def witness_controls(im, proof):
    # Change only disjoint witnesses. No prediction needs a compared .text byte.
    for start, n in HIDDEN.items():
        reject(witness, im, start, n)
    pair = list(bridge_candidates(im, 80))
    pair[0]["state"] += 8
    reject(translation, proof["callers"], pair)
    for info in proof["callers"].values():
        pos = im._offset(".text", info["site"]+1)
        im.data[pos] ^= 1
        reject(parents, im)
        im.data[pos] ^= 1
        candidates = list(bridge_candidates(im, info["row"]))
        reject(match_bridge, [], info["books"], proof["l4_translation"])
        reject(match_bridge, candidates*2, info["books"], proof["l4_translation"])
    for address, _ in proof["location"]["references"]:
        pos = im._offset(".text", address+3)
        im.data[pos] ^= 1
        reject(neighbors, im, proof["common"])
        im.data[pos] ^= 1
    for k in ("copy", "free", "cleanup", "registry", "overflow"):
        bad = proof["common"] | {k: proof["common"][k]+8}
        reject(neighbors, im, bad)
    return dict(overlap=3, changed_l4_spacing=1, changed_callers=3, missing_bridge=3, duplicate_bridge=3,
                changed_location_references=2, wrong_slots=5)


def crosscheck(raw, objects, rows):
    # The earlier observations are only consulted after both placement runs.
    folder = ROOT / "research/work-items" / PRIOR
    require((folder / "bodies.bin").read_bytes() == raw, "prior compiler bodies")
    prior = json.loads((folder / "records.json").read_text())["records"]
    archived = json.loads((HERE / "records.json").read_text())["records"]
    for obj, row, prev, rec in zip(objects, rows, prior, archived, strict=True):
        require(obj == {k: rec[k] for k in obj}, "object projection")
        require(prev["start"] == row["start"] == rec["start"], "prior extent")
        for a, b in zip(obj["relocations"], prev["relocations"], strict=True):
            require((a["offset"], a["width"], a["kind"], a["addend"], role(a)) ==
                    (b["offset"], b["width"], b["kind"], b["addend"], role(b)),
                    "prior compiler RELA agreement")


def caller_checks(im):
    # Prior caller builds leave the incoming call fields unresolved. Check their
    # compilation evidence after prediction, including the row-layout instructions.
    report = []
    for packet, path, metadata, addresses in [
        ("RE-011-i3921-info-api-relocations-wave2-115", "placed.bin", "comparison.json",
         {0x273bb10: 0xce, 0x273bd20: 0xce}),
        ("RE-010-node115-dex-par-collect-wrapper", "body.bin", "records.json", {0x2bdf210: 0x51}),
        ("RE-001-node115-exact-copy-registration", "placed-differing.bin", "differing.json",
         {0x2d55d30: 0x24}),
    ]:
        folder = ROOT / "research/work-items" / packet
        corpus = (folder / path).read_bytes()
        records = json.loads((folder / metadata).read_text())["records"]
        for va, call in addresses.items():
            rec = one((r for r in records if r["start"] == va), "parent record")
            n, offset = rec["end"]-va, rec["source_offset"]
            src = corpus[offset:offset+n]
            require(digest(src) == rec["source_body_sha256"], "parent source digest")
            fields = rec["relocations"]
            require(any(f["offset"] == call and f["kind"] == 4 for f in fields), "parent RELA")
            result = compare(src, witness(im, va, n), fields)
            require(result["relocation_qualified"], "parent comparison")
            report.append(dict(packet=packet, start=va, call_field=call, bytes=n,
                               source_sha256=digest(src), fixed=result["non_relocation_bytes"]))
    return report


def exact(body, target):
    require(body == target, "unmasked placement")


def replay(write=False):
    im = unwind.load_target()
    require(digest(im.data) == SHA, "node #115 identity")
    print(HERE.name, SHA)
    raw = (HERE / "bodies.bin").read_bytes()
    objects = json.loads((HERE / "objects.json").read_text())
    first = predict(hide(im, 0xa5), raw, objects)
    hidden = hide(im, 0x5a)
    placed, rows, proof = predict(hidden, raw, objects)
    require(first == (placed, rows, proof), "poison independence")
    print("Independent prediction under 0xa5 and 0x5a", digest(placed))
    controls = witness_controls(hidden, proof)
    print("Disjoint witness controls", json.dumps(controls, sort_keys=True))
    print("Overflow Location copies", len(proof["location"]["candidates"]),
          "selected", hex(proof["common"]["location"]))
    crosscheck(raw, objects, rows)
    proof["parent_objects"] = caller_checks(hidden)
    print("Verified four prior caller builds outside their relocation fields")
    bad_relas = bad_bits = swaps = aliases = 0
    for row, obj in zip(rows, objects, strict=True):
        va, off = row["start"], row["source_offset"]
        source, result = [buf[off:off+HIDDEN[va]] for buf in (raw, placed)]
        target = im.body(va, HIDDEN[va])
        fields = obj["relocations"]
        exact(result, target)
        before = compare(source, target, fields)
        after = compare(result, target, [])
        require(before["relocation_qualified"] and after["raw_equal"], "raw comparisons")
        row.update(unplaced=before, placed=after, source_sha256=digest(source),
                   target_sha256=digest(target), remaining_relocations=[])
        info = proof["callers"][row["caller"]]
        print(f'{va:#x} via {info["site"]:#x} bridge {info["bridge"]:#x} fold {info["fold"]:#x}',
              "raw", before["raw_equal_bytes"], "fixed", before["equal_non_relocation_bytes"],
              "/", before["non_relocation_bytes"], "placed", after["raw_equal_bytes"],
              "/", len(result), "unresolved", after["relocation_bytes"])
        bindings = {f["role"]: f["destination"] for f in row["fields"]}
        for idx, f in enumerate(fields):
            for bad in (dict(width=8), dict(kind=0), dict(addend=0), dict(symbol="unresolved")):
                reject(put_fields, source, fields[:idx]+[f | bad]+fields[idx+1:], va, bindings)
                bad_relas += 1
            for pos in range(f["offset"], f["offset"]+4):
                changed = bytearray(result)
                changed[pos] ^= 1
                reject(exact, changed, target)
                bad_bits += 1
        for candidate in proof["callers"].values():
            if candidate["bridge"] == info["bridge"]:
                continue
            wrong = bindings | {"bridge": candidate["bridge"]}
            changed, _ = put_fields(source, fields, va, wrong)
            require(compare(changed, target, fields)["relocation_qualified"], "masked bridge control")
            reject(exact, changed, target)
            swaps += 1
        for loc in proof["location"]["candidates"]:
            if loc != bindings["location"]:
                changed, _ = put_fields(source, fields, va, bindings | {"location": loc})
                require(compare(changed, target, fields)["relocation_qualified"], "masked alias control")
                reject(exact, changed, target)
                aliases += 1
    controls.update(bad_relas=bad_relas, changed_field_bytes=bad_bits, bridge_swaps=swaps,
                    alternative_locations=aliases)
    print("Rejected", bad_relas, "bad RELAs,", bad_bits, "changed field bytes,",
          swaps, "bridge swaps,", aliases, "Location aliases")
    doc = dict(node_sha256=SHA, objects_sha256=digest((HERE / "objects.json").read_bytes()),
               unplaced_sha256=digest(raw), placed_sha256=digest(placed), controls=controls,
               witnesses=proof, records=rows)
    report = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    for name, buf in (("placed.bin", placed), ("comparison.json", report)):
        if write:
            (HERE / name).write_bytes(buf)
        require((HERE / name).read_bytes() == buf, f"archive {name}")
        print(digest(buf), name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="regenerate local placement evidence")
    replay(parser.parse_args().write)
