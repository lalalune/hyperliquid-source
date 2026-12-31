"""RE-009 #3910. Predict two 168-byte record destructors with both copies hidden."""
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
HELD = (0x2ee7a10, 0x3d8fc80)
PEER = "research/work-items/RE-009-i3910-record-unwind/sections.json"
OLD = "research/work-items/RE-001-node115-exact-copy-registration"
WITNESSES = {
    "_rjem_sdallocx": (0x635de30, 165, "jemalloc-source-link", 84307),
    "panic_in_cleanup": (0x1680cab, 20, "sysroot-call-link", 3181),
    "rust_eh_personality": (0x5cad7b0, 1439, "std-vtable-link", 4788),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def only(seq, why):
    choices = set(seq)
    require(len(choices) == 1, f"{why}: {len(choices)} candidates")
    return choices.pop()


def value(raw, pos):
    return struct.unpack_from("<i", raw, pos)[0]


def read(im, name, pc, size):
    off = im._offset(name, pc)
    require(im._offset(name, pc+size-1) == off+size-1, "section overflow")
    return bytes(im.data[off:off+size])


def section(im, name):
    require(name in (".rela.dyn", ".rela.plt", ".plt"), "whole section read")
    s = im.secs[name]
    return read(im, name, s["address"], s["size"])


def hide(im, byte):
    out = copy(im)
    out.data = bytearray(im.data)
    out.fdes = {pc: row for pc, row in im.fdes.items() if pc not in HELD}
    out._frames = {}
    starts = sorted(im.fdes)
    base = im.secs[".eh_frame_hdr"]["address"]
    for pc in HELD:
        row = im.fdes[pc]
        entry = base + 12 + 8*bisect_left(starts, pc)
        for sec, a, n in ((".text", pc, 297), (".eh_frame", row["fde"], 104),
                          (".gcc_except_table", row["lsda"], 28), (".eh_frame_hdr", entry, 8)):
            offset = im._offset(sec, a)
            out.data[offset:offset+n] = bytes([byte])*n
    return out


def witness(im, pc, n):
    require(all(pc+n <= a or a+297 <= pc for a in HELD), "held interval")
    require(im.fdes[pc]["end"] == pc+n, "complete witness FDE")
    return read(im, ".text", pc, n)


def decode(raw, pc):
    rows = {i.address-pc: i for i in MD.disasm(raw, pc)}
    require(sum(i.size for i in rows.values()) == len(raw), "instruction coverage")
    return rows


def call(ins):
    require(ins.mnemonic == "call" and ins.bytes[0] == 0xe8 and ins.size == 5, "PLT32 call")
    return ins.operands[0].imm


def compiler():
    blob = (HERE / "compiler.json").read_bytes()
    src = json.loads(blob)
    require(all(digest((ROOT / p).read_bytes()) == h for p, h in src["inputs"].items()) and
            digest((HERE / "probe.rs").read_bytes()) == src["probe_sha256"], "source identity")
    peer_blob = (ROOT / PEER).read_bytes()
    require(digest(peer_blob) == "9e718b8ac1e7099bc769fb421ce5e4d302bfeaf3669356374bf8e439b09d7517",
            "earlier unlinked sections")
    peer = json.loads(peer_blob)["record"]
    template = src["templates"]["record"]
    raw = bytes.fromhex(template["raw"])
    ins = decode(raw, 0)
    fixed = [r for r in peer["fields"] if r[-1] == "record"]
    require(fixed == [[97, 4, -4, "record"], [209, 4, -4, "record"]], "recursive RELA census")
    alt = bytearray.fromhex(peer["code"])
    for p, k, add, role in fixed:
        require(call(ins[p-1]) == 0 and value(raw, p) == add-p, "local recursion")
        struct.pack_into("<i", alt, p, add-p)
    require(raw == alt and len(raw) == 297, "two Rust builds disagree")
    require([[f["offset"], f["kind"], f["addend"], f["role"]] for f in template["fields"]] ==
            [r for r in peer["fields"] if r[-1] != "record"], "remaining nine fields")
    meta = src["frame"]
    fde = bytes.fromhex(meta["fde"]["raw"])
    other = bytes.fromhex(peer["fde"])
    require(value(fde, 4) == meta["fde"]["offset"]+4-meta["cie"]["offset"] and
            (fde[:4], fde[8:]) == (other[:4], other[8:]) and meta["lsda"] == peer["table"]
            and meta["cie"]["raw"] == peer["cie"], "compiler frame agreement")
    require(len(fde) == 104 and len(bytes.fromhex(meta["lsda"])) == 28, "unwind length")
    return src, digest(blob), digest(peer_blob)


def bindings(im):
    slots = [(p, add) for p, k, add in struct.iter_unpack("<QQq", section(im, ".rela.dyn"))
             if k == 8]
    roles, linked = {}, []
    for key, (pc, size, label, off) in WITNESSES.items():
        path = f"research/work-items/RE-002-node115-{label}/linked-code.bin"
        code = (ROOT / path).read_bytes()[off:off+size]
        require(witness(im, pc, size) == code, f"linked {key}")
        sec = im.secs[".data" if key == "rust_eh_personality" else ".got"]
        roles[key] = only((p for p, ref in slots if ref == pc and
                           sec["address"] <= p < sec["address"]+sec["size"]), key)
        linked.append(dict(role=key, pc=pc, path=path, offset=off, size=size, sha256=digest(code)))
    names = [s[0] for s in im._symtab(".dynsym", ".dynstr")]
    slot = only((a for a, k, add in struct.iter_unpack("<QQq", section(im, ".rela.plt"))
                 if k & 0xffffffff == 7 and names[k >> 32] == "_Unwind_Resume" and add == 0),
                "resume jump slot")
    plt = MD.disasm(section(im, ".plt"), im.secs[".plt"]["address"])
    roles["_Unwind_Resume"] = only((i.address for i in plt if i.bytes[:2] == b"\xff\x25" and
                                   i.address+i.size+i.disp == slot), "resume stub")
    return roles, dict(linked=linked, jump_slot=slot, bindings=roles)


def place(template, pc, roles):
    out = bytearray.fromhex(template["raw"])
    used = set()
    for field in template["fields"]:
        key, p = field["role"], field["offset"]
        kind = 4 if key in ("record", "_Unwind_Resume") else 9
        require((field["kind"], field["width"], field["addend"]) == (kind, 4, -4),
                "invalid RELA")
        require(out[p:p+4] == bytes(4) and used.isdisjoint(range(p, p+4)), "field overlap")
        struct.pack_into("<i", out, p, roles[key] - pc - p - 4)
        used.update(range(p, p+4))
    return bytes(out)


def callers(im, src, roles):
    vector = src["templates"]["vector"]
    raw = bytes.fromhex(vector["raw"])
    vectors, tagged = [], []
    for start, f in im.fdes.items():
        size = f["end"] - start
        if size == 119:
            body = witness(im, start, size)
            if not compare(raw, body, vector["fields"])["relocation_qualified"]:
                continue
            ins = decode(body, start)
            offsets = [r["offset"]-1 for r in vector["fields"] if r["role"] == "record"]
            dest = only((call(ins[o]) for o in offsets), "vector cleanup calls")
            require(place(vector, start, roles | {"record": dest}) == body, "vector placement")
            vectors.append(dict(caller=start, calls=offsets, destination=dest, size=size,
                                sha256=digest(body)))
        elif size == 1045:
            body = witness(im, start, size)
            ins = decode(body, start)
            sites = []
            for o, i in ins.items():
                a, b = ins.get(o-4), ins.get(o+5)
                if not (i.mnemonic == "call" and i.bytes[0] == 0xe8 and a and b):
                    continue
                if (a.mnemonic == "lea" and a.op_str.startswith("rdi, [rbx + ") and
                        b.mnemonic == "mov" and b.op_str.startswith("rsi, qword ptr [rbx + ")
                        and b.disp - a.disp == 168):
                    sites.append((o, a.disp, b.disp, call(i)))
            if [row[1] for row in sites] == [8, 16]:
                dest = only((row[3] for row in sites), "tagged cleanup calls")
                tagged.append(dict(caller=start, sites=sites, destination=dest, size=size,
                                   sha256=digest(body)))
    require(len(vectors) == len(tagged) == 1, "unique caller classes")
    routes = vectors + tagged
    require(tuple(sorted(r["destination"] for r in routes)) == HELD, "incoming destinations")
    return routes


def unwind_bytes(im, template, roles, pc, starts, all_starts):
    pos = bisect_left(starts, pc)
    left, right = (im.fdes[a] for a in starts[pos-1:pos+1])
    cie = only([left["cie"], right["cie"]], "neighbor CIE")
    fde = left["fde"] + len(im._record_bytes(left["fde"]))
    prev = im.frame(left["start"])["lsda"]
    table = left["lsda"] + ((len(prev) + 3) & ~3)
    lsda = bytes.fromhex(template["lsda"])
    frame = bytearray.fromhex(template["fde"]["raw"])
    require(fde + len(frame) == right["fde"] and table + len(lsda) == right["lsda"],
            "inconsistent unwind gap")
    c = bytearray.fromhex(template["cie"]["raw"])
    struct.pack_into("<i", c, 19, roles["rust_eh_personality"]-cie-19)
    require(c == read(im, ".eh_frame", cie, len(c)), "CIE or personality")
    struct.pack_into("<ii", frame, 4, fde+4-cie, pc-fde-8)
    struct.pack_into("<i", frame, 17, table-fde-17)
    base = im.secs[".eh_frame_hdr"]["address"]
    fmt, count = struct.unpack("<4s4xI", read(im, ".eh_frame_hdr", base, 12))
    require(fmt == b"\x01\x1b\x03\x3b" and count == len(all_starts), "header encoding")
    entry = base + 12 + 8*bisect_left(all_starts, pc)
    search = struct.pack("<ii", pc-base, fde-base)
    rows = [(".eh_frame", fde, bytes(frame)), (".gcc_except_table", table, lsda),
            (".eh_frame_hdr", entry, search)]
    return rows, dict(left=left, right=right, cie=cie, cie_sha256=digest(c))


def predict(im, src):
    roles, info = bindings(im)
    routes = callers(im, src, roles)
    starts = sorted(pc for pc, row in im.fdes.items() if row["lsda"])
    entries = sorted([*im.fdes, *(r["destination"] for r in routes)])
    result = {}
    for route in routes:
        pc = route["destination"]
        body = place(src["templates"]["record"], pc, roles)
        ins = decode(body, pc)
        require(call(ins[96]) == call(ins[208]) == pc, "local calls changed")
        frames, anchors = unwind_bytes(im, src["frame"], roles, pc, starts, entries)
        result[pc] = (body, frames, anchors)
    return result, info | dict(callers=routes)


def alternate_children(im, src):
    """Enumerate every outside sibling, including those sharing a child."""
    row = src["templates"]["record"]
    fields = row["fields"] + [dict(offset=p, kind=4, width=4, addend=-4) for p in (97, 209)]
    raw = bytes.fromhex(row["raw"])
    pairs = []
    for a, f in im.fdes.items():
        if f["end"]-a != 297:
            continue
        code = witness(im, a, 297)
        if compare(raw, code, fields)["relocation_qualified"]:
            ins = decode(code, a)
            dest = only([call(ins[96]), call(ins[208])], "alternate child pair")
            pairs.append((a, dest))
    roots = sorted({dest for _, dest in pairs})
    require(len(roots) == 2 and all((p, p) in pairs for p in roots), "self-recursive alternatives")
    return sorted(pairs), roots


def must_reject(op, label):
    try:
        op()
    except ValueError as err:
        require(label in str(err), "unexpected negative result")
        return
    raise ValueError(f"negative accepted: {label}")


def corruptions(im, src, info):
    roles = info["bindings"]
    out = []
    for route, reason in zip(info["callers"], ("vector cleanup calls", "tagged cleanup calls")):
        off = route["calls"][0] if "calls" in route else route["sites"][0][0]
        where = route["caller"]+off+1
        pos = im._offset(".text", where)
        im.data[pos] ^= 1
        try:
            must_reject(lambda: callers(im, src, roles), reason)
        finally:
            im.data[pos] ^= 1
        out.append(where)
    row = src["templates"]["record"]
    for change in (dict(kind=4), dict(width=8), dict(addend=0)):
        bad = row | dict(fields=[row["fields"][0] | change] + row["fields"][1:])
        must_reject(lambda: place(bad, HELD[0], roles), "invalid RELA")
    must_reject(lambda: witness(im, HELD[0], 297), "held interval")
    entries = sorted([*im.fdes, *HELD])
    starts = sorted(a for a, f in im.fdes.items() if f["lsda"])
    right = starts[bisect_left(starts, HELD[0])]
    neighbor = im.fdes[right] = im.fdes[right].copy()
    for field in ("fde", "lsda"):
        neighbor[field] += 4
        try:
            must_reject(lambda: unwind_bytes(im, src["frame"], roles, HELD[0], starts, entries),
                        "inconsistent unwind gap")
        finally:
            neighbor[field] -= 4
    return dict(caller_operands=out, malformed_fields=["kind", "width", "addend"],
                header_gap_anchor=right, shifts=["fde+4", "lsda+4"], forbidden_witness=HELD[0])


def prior():
    old = ROOT / OLD
    rows = json.loads((old / "strict.json").read_bytes())["records"]
    blob = (old / "placed-strict.bin").read_bytes()
    seen = {}
    for index, row in enumerate(rows):
        pc = row["start"]
        if pc not in HELD:
            continue
        off = row["source_offset"]
        raw = blob[off:off+297]
        require(row["end"] == pc+297 and digest(raw) == row["source_body_sha256"], "prior source")
        seen[pc] = (raw, row["relocations"], dict(index=index, offset=off, sha256=digest(raw)))
    require(tuple(sorted(seen)) == HELD, "prior census")
    return seen


def reject_flips(raw, target):
    changed = bytearray(raw)
    for i in range(len(raw)):
        changed[i] ^= 1
        require(changed != target, "accepted byte change")
        changed[i] ^= 1
    return len(raw)


def alternatives(pc, placed, target, template, roots):
    wrong = []
    nearest = min(roots, key=lambda p: abs(pc-p))
    for other in sorted(set(roots) | (set(HELD)-{pc})):
        for offsets in ((97,), (209,), (97, 209)):
            alt = bytearray(placed)
            for p in offsets:
                struct.pack_into("<i", alt, p, other-pc-p-4)
            diff = compare(alt, target, template["fields"])
            require(not diff["relocation_qualified"] and not diff["raw_equal"],
                    "non-local child accepted")
            wrong.append(dict(child=other, calls=offsets, nearest_outside=other == nearest,
                              differences=diff["raw_difference_offsets"]))
    omissions = []
    for field in template["fields"]:
        p = field["offset"]
        alt = bytearray(placed)
        alt[p:p+4] = bytes(4)
        diff = compare(alt, target, template["fields"])
        require(not diff["raw_equal"] and diff["relocation_qualified"], "omission control")
        omissions.append(dict(offset=p, differences=diff["raw_difference_offsets"]))
    return dict(other_children=wrong, missing_operands=omissions)


def check(im, src, first, roots):
    # No prior report, linked body or held frame was read by predict().
    predicted, info = first
    old = prior()
    code, records, metadata = bytearray(), [], []
    row = src["templates"]["record"]
    for pc in HELD:
        body, frames, anchors = predicted[pc]
        original, mask, reference = old[pc]
        actual = read(im, ".text", pc, 297)
        require(im.fdes[pc]["end"] == pc+297, "held FDE extent")
        before = compare(bytes.fromhex(row["raw"]), actual, row["fields"])
        earlier = compare(original, actual, mask)
        after = compare(body, actual, [])
        require(before["relocation_qualified"] and before["relocation_bytes"] == 36, "compiler fields")
        require(earlier["raw_equal"] and earlier["relocation_bytes"] == 36, "old registration")
        require(after["raw_equal"] and after["relocation_bytes"] == 0, f"raw text {pc:#x}")
        tests = alternatives(pc, body, actual, row, roots)
        records.append(dict(start=pc, end=pc+297, source_offset=len(code), placed_sha256=digest(body),
                            target_body_sha256=digest(actual), unlinked=before, placed=after,
                            prior=reference | dict(mask=mask, comparison=earlier), relocations=[],
                            negatives=tests, neighbor_frames=anchors, rejected_flips=reject_flips(body, actual)))
        code.extend(body)
        f = im.frame(pc)
        require(f["fde"] == frames[0][1] and f["lsda_va"] == frames[1][1] and
                f["personality"] == "rust_eh_personality" and f["lsda"]+bytes(3) == frames[1][2],
                "placed unwind targets")
        for name, a, expected in frames:
            observed = read(im, name, a, len(expected))
            result = compare(expected, observed, [])
            require(result["raw_equal"], f"unwind {name} {pc:#x}")
            metadata.append(dict(pc=pc, address=a, section=name, size=len(expected),
                                 raw=expected.hex(), comparison=result,
                                 rejected_flips=reject_flips(expected, observed)))
        print(f"{pc:#x}  compiler {before['raw_equal_bytes']}/297  prior {earlier['raw_equal_bytes']}/297"
              f" ({earlier['relocation_bytes']} masked)  placed 297/297 unmasked  unwind 140/140")
    return bytes(code), records, metadata


def main(write=False):
    src, capture_sha, peer_sha = compiler()
    im = unwind.load_target()
    require(digest(im.data) == SHA, "node #115")
    print("node #115", SHA)
    first = predict(hide(im, 0x55), src)
    other = hide(im, 0xaa)
    require(first == predict(other, src), "fill-dependent predictions")
    print("two redactions agree on code, unwind entries and all witnesses")
    pairs, roots = alternate_children(other, src)
    neg = corruptions(other, src, first[1])
    code, records, metadata = check(im, src, first, roots)
    report = dict(target="node115", target_sha256=SHA, compiler_sha256=capture_sha,
                  earlier_compiler_sha256=peer_sha, fills=[85, 170], witnesses=first[1],
                  rejected_inputs=neg, disjoint_record_calls=pairs, alternative_roots=roots,
                  records=records, unwind_checks=metadata)
    for name, blob in (("placed.bin", code),
                       ("comparison.json", json.dumps(report, indent=2, sort_keys=True).encode() + b"\n")):
        path = HERE / name
        if write:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, f"drift in {name}")
        print(name, len(blob), digest(blob))
    print("rejected", sum(r["rejected_flips"] for r in records+metadata),
          "byte changes, 18 omissions, 18 alternate call assignments,")
    print("two caller mutations, two shifted unwind gaps, malformed RELAs and held witness")
    print("PASS 594 unmasked code bytes and 280 unwind bytes checked, no new data registration")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", action="store_true")
    main(parser.parse_args().record)
