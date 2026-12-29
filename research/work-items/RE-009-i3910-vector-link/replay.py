"""RE-009 #3910. Resolve twenty cleanup bodies without reading any of their code."""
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
from capture import source_name
import unwind_compare_115 as unwind

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Only the registered extents enter the predictor. The incoming edges and the
# caller's stride assign the 202-byte instances, including the high copies.
HELD = dict.fromkeys((
    0x1c546d0, 0x1c54880, 0x22fd4f0, 0x22fd800, 0x242a5b0, 0x242a760,
    0x24ab0b0, 0x24ab350, 0x26a9f30, 0x26aa2c0, 0x2776a70, 0x2776d40,
    0x2ddb3a0, 0x2ddb800, 0x5b0d3b0, 0x5b0db60,
), 202) | {0x26b16d0: 300, 0x23128d0: 316, 0x4e51090: 300, 0x5b269c0: 316}
WIDE = (0x1c539b0, 0x1c53d70, 0x2428410, 0x2428930, 0x24a9b70, 0x24aa210,
        0x26a7c50, 0x26a8140, 0x2774b90, 0x2775200, 0x2dd7600, 0x2dd80f0)
WITNESSES = {
    "_rjem_sdallocx": (0x635de30, 165, "jemalloc-source-link", 84307),
    "panic_in_cleanup": (0x1680cab, 20, "sysroot-call-link", 3181),
    "rust_eh_personality": (0x5cad7b0, 1439, "std-vtable-link", 4788),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def only(seq, why):
    values = set(seq)
    require(len(values) == 1, f"ambiguous {why}: {len(values)} choices")
    return values.pop()


def nearest(seq, start):
    distance = min(abs(start-p) for p in seq)
    return only((p for p in seq if abs(start-p) == distance), "link locality")


def section(im, name):
    s = im.secs[name]
    require(name != ".text", "read text via checked witnesses")
    return bytes(im.data[s["offset"]:s["offset"]+s["size"]])


def blank(im, value):
    """Redact the comparison corpus, including metadata for all four root windows."""
    redacted = copy(im)
    redacted.data = bytearray(im.data)
    redacted._frames = {}
    for start, size in HELD.items():
        row = im.fdes[start]
        require(row["end"]-start == size, "registered FDE")
        ranges = [(".text", start, size)]
        if size != 202:
            ranges.extend([(".eh_frame", row["fde"], 104),
                           (".gcc_except_table", row["lsda"], 32 if size == 300 else 36)])
        for name, pc, n in ranges:
            at = im._offset(name, pc)
            redacted.data[at:at+n] = bytes([value])*n
    # Neither LSDA pointers nor CIE pointers of measured FDEs are available.
    redacted.fdes = {pc: row for pc, row in im.fdes.items() if pc not in HELD}
    return redacted


def witness(im, pc, n):
    require(all(pc+n <= a or a+b <= pc for a, b in HELD.items()), "overlapping witness")
    require(pc in im.fdes and im.fdes[pc]["end"] == pc+n, "witness FDE")
    return bytes(im.body(pc, n))


def insns(im, pc, n):
    rows = {i.address-pc: i for i in MD.disasm(witness(im, pc, n), pc)}
    require(sum(i.size for i in rows.values()) == n, f"witness decode at {pc:#x}")
    return rows


def edge(ins, pos, op="call"):
    i = ins[pos]
    require(i.mnemonic == op and i.bytes[0] == (0xe8 if op == "call" else 0xe9), "direct edge")
    return i.operands[0].imm


def rip(ins):
    require(ins.disp_size == 4 and "rip +" in ins.op_str, "RIP operand")
    return ins.address+ins.size+ins.disp


def dynamic(im):
    # Require disjoint, previously linked Rust/native code for each local symbol.
    rels = [(addr, add) for addr, info, add in struct.iter_unpack("<QQq", section(im, ".rela.dyn"))
            if info == 8]
    linked, common = [], {}
    for key, (va, size, packet, offset) in WITNESSES.items():
        path = f"research/work-items/RE-002-node115-{packet}/linked-code.bin"
        code = (ROOT / path).read_bytes()[offset:offset+size]
        require(code == witness(im, va, size), f"linked {key}")
        sec = im.secs[".data" if key == "rust_eh_personality" else ".got"]
        common[key] = only((a for a, v in rels if v == va
                            and sec["address"] <= a < sec["address"]+sec["size"]), key)
        linked.append(dict(role=key, start=va, path=path, offset=offset, size=size, sha256=digest(code)))
    names = [s[0] for s in im._symtab(".dynsym", ".dynstr")]
    slot = only((a for a, info, add in struct.iter_unpack("<QQq", section(im, ".rela.plt"))
                 if info & 0xffffffff == 7 and add == 0 and names[info >> 32] == "_Unwind_Resume"),
                "unwind slot")
    plt = MD.disasm(section(im, ".plt"), im.secs[".plt"]["address"])
    common["_Unwind_Resume"] = only((i.address for i in plt if i.bytes[:2] == b"\xff\x25"
                                     and rip(i) == slot), "unwind stub")
    return common, dict(linked=linked, jump_slot=slot)


def short_vector(im, pc):
    ins = insns(im, pc, 187)
    return only([edge(ins, o) for o in (0x2e, 0x4e, 0x79, 0x85, 0xa8)] +
                [edge(ins, 0x67, "jmp")], "short vector calls")


def vector_plan(im):
    # First recover the twelve strides and record entries from inlined wide drops.
    plan, wide, routes, records = {}, {}, [], set()
    for pc in WIDE:
        ins = insns(im, pc, 952)
        vec = only((edge(ins, i) for i in (0x30a, 0x316, 0x39d)), "wide vector calls")
        stride = only((ins[i].operands[-1].imm for i in (0x48, 0x88, 0xb4, 0x1e5, 0x37e)), "row stride")
        require(stride in (200, 208) and ins[0x48].mnemonic == "add" and ins[0xb4].mnemonic == "imul",
                "wide row instructions")
        record = only((edge(ins, i) for i in (0x4f, 0x8f, 0xfe, 0x15e, 0x1ef, 0x23c, 0x2cb, 0x35b)),
                      "recursive record calls")
        require(vec not in plan, "distinct wide vectors")
        wide[pc] = stride
        records.add(record)
        plan[vec] = (f"vec{stride}", {"record": record})
        routes.append(dict(outer=pc, stride=stride, vector=vec, record=record))

    # Follow the producer through insert and from_iter to the out-of-line sort.
    # This determines the two upper strides without inspecting the vector loops.
    low = only(records, "lower record")
    high = only((edge(insns(im, a, size), off) for a, size, off in (
        (0x56214f0, 313, 0x5a), (0x5a3b560, 313, 0x5a),
        (0x563df60, 254, 0x4a), (0x5a55220, 254, 0x4a))), "upper record")
    require(low != high, "distinct record copies")
    for pc in (0x22b6490, 0x22b6cd0, 0x22b7510, 0x22b7d50):
        api = insns(im, pc, 2099)
        insert = edge(api, 0x363)
        entry = insns(im, insert, 1872)
        stride = wide[edge(entry, 0x73d)]
        require(edge(api, 0x3c0) == low, "producer record")
        vec = edge(api, 0x754)
        require(short_vector(im, edge(api, 0x37c)) == vec, "short producer cleanup")
        build = edge(entry, 0x1ba)
        collector = insns(im, build, 431)
        require(edge(insns(im, edge(collector, 0x187), 223), 0x3b) == edge(api, 0x37c),
                "collector cleanup")
        sort = int(im.slots[rip(collector[0x174])], 16)
        upper = edge(insns(im, sort, 263), 0xf4)
        short = edge(insns(im, upper, 223), 0x3b)
        other = short_vector(im, short)
        for v, dest in ((vec, low), (other, high)):
            require(nearest((low, high), v) == dest, "record copy locality")
            binding = (f"vec{stride}", {"record": dest})
            require(plan.setdefault(v, binding) == binding, "producer pair agreement")
        routes.append(dict(producer=pc, insert=insert, stride=stride, collector=build,
                           vector=vec, sort=sort, upper=upper, short=short, upper_vector=other))
    require(len(plan) == 16, "vector count")
    return plan, dict(routes=routes, records=[low, high])


def writers(im):
    # Only an independently identified imported-operation address is used here.
    update = 0x160b3a0
    require(im.fdes[update]["end"] == update+2350, "writer update extent")
    got = only((p for p, ref in im.slots.items() if ref == hex(update)), "writer update slot")
    found = []
    for a, f in im.fdes.items():
        n = f["end"]-a
        if n not in (260, 348):
            continue
        code = witness(im, a, n)
        if code[0x34:0x37] != b"\x48\x8b\x2d" or a+0x3b+struct.unpack_from("<i", code, 0x37)[0] != got:
            continue
        ins = insns(im, a, n)
        call = ins[0x59 if n == 260 else 0x5d]
        require(rip(ins[0x34]) == got and (call.mnemonic, call.op_str) == ("call", "rbp"), "writer")
        found.append(a)
    require(len(found) == 3, "writer census")
    return sorted(found)


def child_pool(im, src):
    # Keep every independently compatible alternative. Two disjoint 316-byte
    # functions have the same compiler CFI and LSDA as our two held intervals.
    pool = [pc for pc, n in HELD.items() if n == 316]
    fde = bytes.fromhex(src["unwind"]["fde"])
    lsda = bytes.fromhex(src["unwind"]["lsda"])
    for pc, row in im.fdes.items():
        if row["end"] != pc+316 or not row["lsda"]:
            continue
        candidate = im._record_bytes(row["fde"])
        if candidate[12:17] != fde[12:17] or candidate[21:] != fde[21:]:
            continue
        pos = im._offset(".gcc_except_table", row["lsda"])
        if im.data[pos:pos+len(lsda)] == lsda:
            pool.append(pc)
    require(len(pool) == 4, "child census")
    return sorted(pool)


def root_plan(im, inputs):
    roots = {}
    for pc in (0x269a1b0, 0x4e34320, 0x4e34ce0):
        ins = insns(im, pc, 2491)
        root = only((edge(ins, off) for off in (0x905, 0x9a8)), "root calls")
        roots.setdefault(root, []).append(pc)
    require(set(roots) == {pc for pc, n in HELD.items() if n == 300}, "both roots")
    options = writers(im)
    candidates = child_pool(im, inputs["child"])
    plan, routes = {}, []
    for root, callers in roots.items():
        writer = nearest(options, root)
        child = nearest(candidates, writer)
        require(child in HELD and HELD[child] == 316 and child not in plan, "one child per root")
        dest = {"writer": writer, "child": child}
        plan[root] = ("root", dest)
        plan[child] = ("child", dest)
        routes.append(dict(root=root, callers=callers, **dest))
    return plan, dict(routes=routes, writer_candidates=options, child_candidates=candidates)


def place(src, pc, dest):
    data = bytearray.fromhex(src["code"])
    require(len(data) == src["size"], "source extent")
    links = []
    end = 0
    for f in src["fields"]:
        off, key = f["offset"], f["role"]
        symbol = f["symbol"]
        role = source_name(symbol) or ("panic_in_cleanup" if symbol.endswith("16panic_in_cleanup") else symbol)
        require(role == key, "compiler symbol")
        indirect = key in ("_rjem_sdallocx", "panic_in_cleanup")
        require(f["kind"] == (9 if indirect else 4) and f["addend"] == -4
                and f["width"] == 4 and end <= off <= len(data)-4, "compiler field")
        require(src["start"]+off+4+struct.unpack_from("<i", data, off)[0] == f["source_address"],
                "source field value")
        value = dest[key]+f["addend"]-pc-off
        struct.pack_into("<i", data, off, value)
        links.append(dict(offset=off, role=key, address=dest[key], value=value))
        end = off+4
    return bytes(data), links


def frame_plan(im, plan, src, common):
    # The separate .eh_frame_hdr locates the four records. Their own PC and LSDA
    # words are absent. Use the following outside FDE to place each full table.
    hdr = section(im, ".eh_frame_hdr")
    base = im.secs[".eh_frame_hdr"]["address"]
    require(hdr[:4] == b"\x01\x1b\x03\x3b" and
            struct.unpack_from("<I", hdr, 8)[0] == len(im.fdes)+len(HELD), "frame header")
    sites = {base+pc: base+fde for pc, fde in struct.iter_unpack("<ii", hdr[12:]) if base+pc in plan}
    require(sites.keys() == plan.keys(), "four frame-index entries")
    frames = []
    for pc, at in sorted(sites.items()):
        key, _ = plan[pc]
        u = src[key]["unwind"]
        raw = bytes.fromhex(u["fde"])
        lsda = bytes.fromhex(u["lsda"])
        next_row = min((r for r in im.fdes.values() if r["fde"] > at and r["lsda"]),
                       key=lambda r: r["fde"])
        c, ls = next_row["cie"], next_row["lsda"]-len(lsda)
        cie = bytearray.fromhex(u["cie"])
        struct.pack_into("<i", cie, 19, common["rust_eh_personality"]-c-19)
        require(im._record_bytes(c) == cie, "neighbor CIE and personality")
        require((u["fde_va"]+4-struct.unpack_from("<I", raw, 4)[0] == u["cie_va"]
                 and u["fde_va"]+8+struct.unpack_from("<i", raw, 8)[0] == src[key]["start"]
                 and u["fde_va"]+17+struct.unpack_from("<i", raw, 17)[0] == u["lsda_va"]),
                "linked compiler FDE pointers")
        body = bytearray(raw)
        for off, value in ((4, at+4-c), (8, pc-at-8), (17, ls-at-17)):
            struct.pack_into("<i", body, off, value)
        frames.append(dict(pc=pc, cie=c, fde=at, lsda=ls, next_fde=next_row["fde"],
                           next_lsda=next_row["lsda"], fde_hex=body.hex(), lsda_hex=lsda.hex()))
    return frames


def predict(im, inputs):
    common, evidence = dynamic(im)
    vectors, evidence["vectors"] = vector_plan(im)
    roots, evidence["roots"] = root_plan(im, inputs)
    frames = frame_plan(im, roots, inputs, common)
    plan = vectors | roots
    require(plan.keys() == HELD.keys(), "complete extent set")
    # Validate the two disjoint recursive records by placing the separate probe.
    for pc in evidence["vectors"]["records"]:
        data, _ = place(inputs["record"], pc, common | {"record": pc})
        require(witness(im, pc, len(data)) == data, "recursive record witness")
    rows, archive = [], bytearray()
    for pc, (name, extra) in sorted(plan.items()):
        body, links = place(inputs[name], pc, common | extra)
        require(len(body) == HELD[pc], "target extent from call path")
        rows.append(dict(start=pc, end=pc+len(body), source_offset=len(archive), key=name,
                         placed_sha256=digest(body), links=links))
        archive.extend(body)
    return bytes(archive), rows, frames, evidence | dict(common=common)


def crosscheck(inputs, rows):
    # Historical observations, alongside the original linked bytes, only enter
    # after both full predictions have been frozen.
    items = ROOT / "research/work-items"
    prefix = "RE-009-i3910-"
    for packet, keys in [("a-snapshot-vectors", ("vec200", "vec208", "record")),
                         ("a-root-release", ("root", "child"))]:
        old = items / (prefix+packet)
        raw = bytes.fromhex((old / "rebuilt.hex").read_text(encoding="utf-8"))
        require(raw == b"".join(bytes.fromhex(inputs[k]["code"]) for k in keys),
                "independent build disagrees with archived compiler output")
    old = items / (prefix+"snapshot-placement")
    vectors = json.loads((old / "records.json").read_bytes())["bodies"]
    text = (old / "placed.bin").read_bytes()
    upper = items / (prefix+"upper-root-drops")
    prior = json.loads((upper / "census.json").read_bytes())["records"]
    upper_text = (upper / "bodies.bin").read_bytes()
    for row in rows:
        pc, n = row["start"], row["end"]-row["start"]
        if n == 202:
            off = vectors[hex(pc)]["source_offset"]
            require(digest(text[off:off+n]) == row["placed_sha256"], "prior vector comparison")
        elif pc > 0x4000000:
            off = only((r["offset"] for r in prior if r["start"] == pc), "upper comparison")
            require(digest(upper_text[off:off+n]) == row["placed_sha256"], "prior upper drop")


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError(f"accepted mutation in {fn.__name__}")


def exact(a, b):
    require(a == b, "raw bytes differ")


def flip_all(code, target):
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        reject(exact, changed, target)
    reject(exact, code[:-1], target)
    return len(code)


def field_controls(src, dest, pc, im, proof):
    target = im.body(pc, HELD[pc])
    source = bytes.fromhex(src["code"])
    count = 0
    for i, f in enumerate(src["fields"]):
        mutated = list(src["fields"])
        for bad in (dict(kind=0), dict(offset=f["offset"]+1), dict(addend=0), dict(width=8),
                    dict(symbol="unknown"), dict(role="unknown")):
            mutated[i] = f | bad
            reject(place, src | {"fields": mutated}, pc, dest)
        pos = f["offset"]
        corrupt = bytearray(source)
        corrupt[pos] ^= 1
        reject(place, src | {"code": corrupt.hex()}, pc, dest)
        placed, _ = place(src, pc, dest)
        wrong = bytearray(placed)
        wrong[pos] ^= 1
        require(compare(wrong, target, src["fields"])["relocation_qualified"], "mask-only control")
        reject(exact, wrong, target)
        count += 1
    alternatives = dict(record=proof["vectors"]["records"], child=proof["roots"]["child_candidates"],
                        writer=proof["roots"]["writer_candidates"])
    swaps = 0
    for key, choices in alternatives.items():
        if key not in dest:
            continue
        for other in choices:
            if dest[key] != other:
                wrong, _ = place(src, pc, dest | {key: other})
                require(compare(wrong, target, src["fields"])["relocation_qualified"], "swapped helper")
                reject(exact, wrong, target)
                swaps += 1
    return count, swaps


def outside_controls(redacted, inputs):
    for start, n in HELD.items():
        reject(witness, redacted, start, n)
    for pc in (0x269a1b0, 0x4e34320, 0x4e34ce0):
        at = redacted._offset(".text", pc+0x906)
        redacted.data[at] ^= 1
        reject(root_plan, redacted, inputs)
        redacted.data[at] ^= 1
    for pc in WIDE:
        at = redacted._offset(".text", pc+0x30b)
        redacted.data[at] ^= 1
        reject(vector_plan, redacted)
        redacted.data[at] ^= 1
    reject(nearest, (0, 2), 1)
    return dict(overlaps=len(HELD), changed_root_edges=3, changed_vector_edges=len(WIDE), distance_tie=1)


def main(write=False):
    im = unwind.load_target()
    require(digest(im.data) == SHA, "#115 digest")
    print(HERE.name, SHA, "Capstone", capstone.__version__)
    raw_inputs = (HERE / "inputs.json").read_bytes()
    inputs = json.loads(raw_inputs)
    first = predict(blank(im, 0x55), inputs)
    hidden = blank(im, 0xaa)
    placed, rows, frames, proof = predict(hidden, inputs)
    require(first == (placed, rows, frames, proof), "independence from held bytes")
    print("Same code, frame and binding predictions with 0x55 and 0xaa in all held intervals")
    crosscheck(inputs, rows)
    controls = outside_controls(hidden, inputs)
    text_bits = frame_bits = field_count = helper_swaps = 0
    raw_equal = fixed = 0
    for row in rows:
        pc, off = row["start"], row["source_offset"]
        n, name = HELD[pc], row["key"]
        src = inputs[name]
        code = placed[off:off+n]
        target = im.body(pc, n)
        before = compare(bytes.fromhex(src["code"]), target, src["fields"])
        after = compare(code, target, [])
        require(before["relocation_qualified"] and after["raw_equal"], "text placement")
        text_bits += flip_all(code, target)
        bindings = {f["role"]: f["address"] for f in row["links"]}
        nfields, swaps = field_controls(src, bindings, pc, im, proof)
        field_count += nfields
        helper_swaps += swaps
        row.update(target_sha256=digest(target), unplaced=before, placed=after, remaining_relocations=[])
        raw_equal += before["raw_equal_bytes"]
        fixed += before["equal_non_relocation_bytes"]
        print(hex(pc), name, "raw", before["raw_equal_bytes"], "fixed", before["non_relocation_bytes"],
              "fields", nfields, "placed", after["raw_equal_bytes"], "/", n,
              "bindings", {k: hex(v) for k, v in bindings.items() if k in ("child", "record", "writer")})
    data, unwind_rows = bytearray(), []
    for row in frames:
        pc = row["pc"]
        compiled = inputs["root" if HELD[pc] == 300 else "child"]["unwind"]
        require(im.fdes[pc]["cie"] == row["cie"] and
                [list(s) for s in im.frame(pc)["sites"]] == compiled["sites"], "unwind sites")
        for key, section_name in (("fde", ".eh_frame"), ("lsda", ".gcc_except_table")):
            address = row[key]
            require(im.fdes[pc][key] == address, "frame position")
            value = bytes.fromhex(row[key+"_hex"])
            pos = im._offset(section_name, address)
            actual = im.data[pos:pos+len(value)]
            exact(value, actual)
            frame_bits += flip_all(value, actual)
            unwind_rows.append(dict(key=key, pc=pc, section=section_name, address=address,
                                    size=len(value), source_offset=len(data), sha256=digest(value)))
            data.extend(value)
            print(hex(pc), key, hex(address), len(value), "bytes exact")
    controls.update(text_bit_flips=text_bits, frame_bit_flips=frame_bits,
                    truncations=len(rows)+len(unwind_rows), mutated_fields=7*field_count,
                    mask_only_accepted=field_count, swapped_helpers=helper_swaps)
    total = dict(text_windows=len(rows), bytes=len(placed), raw_equal=raw_equal,
                 fixed_bytes=fixed, fields=field_count, placed_equal=len(placed),
                 residual_masks=0, unwind_windows=len(unwind_rows), unwind_bytes=len(data))
    print("Summary", json.dumps(total, sort_keys=True))
    print("Controls", json.dumps(controls, sort_keys=True))
    result = dict(node_sha256=SHA, inputs_sha256=digest(raw_inputs), totals=total, controls=controls,
                  layout_hypothesis="Nearest eligible writer and child within this link, tested by raw equality",
                  witnesses=proof, records=rows, frames=frames, data=unwind_rows)
    files = {"placed.bin": placed, "frames.bin": data,
             "comparison.json": (json.dumps(result, indent=2)+"\n").encode()}
    for name, blob in files.items():
        if write:
            (HERE / name).write_bytes(blob)
        require((HERE / name).read_bytes() == blob, f"archived {name}")
        print(digest(blob), name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="regenerate local prediction and comparison")
    main(parser.parse_args().write)

