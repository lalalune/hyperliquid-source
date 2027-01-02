"""Rebuild the four-check node #115 callers of the shared wallet operation."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare

ELF = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-bucket-timestamp/verify.py"))
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
ROLES = ("reject", "prepare", "wallet", "message", "vtable", "location",
         "unwrap", "failure_drop", "unwind", "cleanup")
MESSAGE = b"called `Result::unwrap()` on an `Err` value"


def digest(data):
    return sha256(data).hexdigest()


def body(im, a):
    base, text = im.text_bytes()
    return text[a-base:im.exact_fde(a)[1]-base]


def operands(raw, a):
    """Decode whole instructions and return operand offsets, including the ModRM byte adjustment."""
    result = []
    end = a
    for ins in MD.disasm(raw, a):
        end = ins.address + ins.size
        if ins.mnemonic == "call" and ins.imm_size == 4:
            result.append((ins.address-a+ins.imm_offset, 4, ins.operands[0].imm))
        elif ins.disp_size == 4 and any(op.type == cs.x86.X86_OP_MEM and
                                        op.mem.base == cs.x86.X86_REG_RIP for op in ins.operands):
            result.append((ins.address-a+ins.disp_offset, 9 if ins.mnemonic == "call" else 2, end+ins.disp))
    if not (end == a + len(raw)):
        raise AssertionError()
    return result


def witnesses(im):
    """Two different callers share the wallet import, error data and cleanup chain."""
    fixed, sources = {}, []
    for a, n, positions in [(0x36aaf10, 230, (81, 143, 150, 157, 171, 189, 220, 226)),
                            (0x3d37d70, 258, (125, 199, 206, 213, 227, 240, 248, 254))]:
        code = body(im, a)
        if not (len(code) == n):
            raise AssertionError()
        calls = {p: (k, d) for p, k, d in operands(code, a)}
        fields = {}
        for role, p in zip(ROLES[2:], positions, strict=True):
            kind, dst = calls[p]
            if not (fixed.setdefault(role, (kind, dst)) == (kind, dst)):
                raise AssertionError()
            fields[role] = [p, kind, dst]
        sources.append(dict(start=a, sha256=digest(code), fields=fields))
    # Both separately analysed TWAP callers materialize a u16 error in place.
    for a in (0x5a305e0, 0x5a33760):
        code = body(im, a)
        if not (len(code) == 3202):
            raise AssertionError()
        if not (code[1124:1143] == bytes.fromhex("66c78424d00000005601488dbc24d0000000e8")):
            raise AssertionError()
        p, kind, dst = next(x for x in operands(code, a) if x[0] == 1143)
        if not (fixed.setdefault("reject", (kind, dst)) == (4, 0x44e0810) == (kind, dst)):
            raise AssertionError()
        sources.append(dict(start=a, sha256=digest(code), fields={"reject": [p, kind, dst]}))
    rel = im.relative()
    for role, target in dict(wallet=0x1588750, unwrap=0x1680c30, cleanup=0x1680cab).items():
        if not (rel[fixed[role][1]] == target):
            raise AssertionError()
    if not (ELF["plt_import"](im, fixed["unwind"][1]) == "_Unwind_Resume"):
        raise AssertionError()
    if not (im.location(fixed["location"][1], rel) == ("base/src/wallet.rs", 38, 55)):
        raise AssertionError()
    if not (im.location(0x63ff108, rel) == ("base/src/wallet.rs", 31, 66)):
        raise AssertionError()
    if not ((453, 2, 0x63ff108) in operands(body(im, 0x1588750), 0x1588750)):
        raise AssertionError()
    vt = fixed["vtable"][1]
    if not (rel[vt] == fixed["failure_drop"][1] and rel[vt+24] == 0x3fb6450):
        raise AssertionError()
    if not (ELF["read_at"](im, vt+8, 16) == struct.pack("<QQ", 24, 8)):
        raise AssertionError()
    if not (ELF["read_at"](im, fixed["message"][1], len(MESSAGE)) == MESSAGE):
        raise AssertionError()
    return fixed, sources


def inputs(obj):
    built = ELF["Build"](obj)
    rows = {}
    for name, (raw, fields) in built.functions.items():
        if not name.startswith(("copy_", "borrow_")):
            continue
        symbols = []
        for role, spec, (p, kind, add, (sym, sec, v)) in zip(
                ROLES, fields, built.operands(".text." + name), strict=True):
            if not (spec == dict(offset=p, kind=kind, addend=-4) and add == -4):
                raise AssertionError()
            if not (raw[p:p+4] == bytes(4) and not v):
                raise AssertionError()
            if role == "message":
                if not (built.data[sec] == MESSAGE):
                    raise AssertionError()
            elif role == "vtable":
                if not (built.data[sec] == struct.pack("<4Q", 0, 24, 8, 0)):
                    raise AssertionError()
                drop, debug = built.operands(sec)
                if not (drop[:3] == (0, 1, 0) and debug[:3] == (24, 1, 0)):
                    raise AssertionError()
                if not ("drop_in_place" in drop[3][0] and "Failure" in drop[3][0]):
                    raise AssertionError()
                if not ("Failure" in debug[3][0] and "Debug" in debug[3][0]):
                    raise AssertionError()
            elif role == "location":
                (off, k, addend, (_, path, index)), = built.operands(sec)
                if not ((off, k, addend, index) == (0, 1, 0, 0)):
                    raise AssertionError()
                size, line, col = struct.unpack_from("<QII", built.data[sec], 8)
                if not (built.data[path][:size] == b"src/wallet_result.rs"):
                    raise AssertionError()
                if not (".unwrap()" in (ROOT / "src/node115-base/src/wallet_result.rs").read_text().splitlines()[line-1]):
                    raise AssertionError()
            elif role == "prepare":
                if not (name in sym and "7prepare17h" in sym):
                    raise AssertionError()
            elif role in ("reject", "failure_drop"):
                if not (("Pending" if role == "reject" else "Failure") in sym and "4drop17h" in sym):
                    raise AssertionError()
            else:
                suffix = dict(wallet="wallet_op", unwind="_Unwind_Resume",
                              unwrap="6result13unwrap_failed", cleanup="16panic_in_cleanup")
                if not (sym.endswith(suffix[role])):
                    raise AssertionError()
            symbols.append(sym)
        if not (len(raw) in (237, 243)):
            raise AssertionError()
        rows[name] = raw, fields, symbols
    if not (len(rows) == 26):
        raise AssertionError()
    return rows


def preparations(im):
    """Use a separate caller's 564-byte helper as the comparison template."""
    peer = 0x3d37d70
    ref, = [dst for p, k, dst in operands(body(im, peer), peer) if p == 83 and k == 4]
    template = body(im, ref)
    if not (len(template) == 564):
        raise AssertionError()
    sites = operands(template, ref)
    if not (len(sites) == 22):
        raise AssertionError()
    key = [(p, k) for p, k, _ in sites]

    def normalized(code):
        copy = bytearray(code)
        for p, _ in key:
            copy[p:p+4] = bytes(4)
        return copy

    mask = normalized(template)
    if not (digest(mask) == "b43380b9bd79d3c5e34dc74dd2211b3438ba9341b32dc552761712f57854eda9"):
        raise AssertionError()
    base, text = im.text_bytes()
    rows = {}
    for a, end in im.fde_ends.items():
        if end-a != len(template) or not base <= a < end <= base+len(text):
            continue
        raw = text[a-base:end-base]
        if normalized(raw) != mask:
            continue
        edges = operands(raw, a)
        if not ([(p, k) for p, k, _ in edges] == key and edges[2:] == sites[2:]):
            raise AssertionError()
        (p, k, child), (q, t, table) = edges[:2]
        if not ((p, k, q, t) == (23, 4, 117, 2)):
            raise AssertionError()
        offsets = struct.unpack("<6i", ELF["read_at"](im, table, 24))
        jumps = [table+n-a for n in offsets]
        if not (jumps == [130, 232, 202, 217, 187, 405]):
            raise AssertionError()
        if not (set(jumps) <= {i.address-a for i in MD.disasm(raw, a)}):
            raise AssertionError()
        rows[a] = dict(start=a, sha256=digest(raw), table=table, jumps=jumps,
                       child=child, child_sha256=digest(body(im, child)))
    if not (len(rows) == len({r["child"] for r in rows.values()}) == len({r["table"] for r in rows.values()}) == 21):
        raise AssertionError()
    return ref, rows, sites


def partner(im, start, compiler, slots, helpers):
    """Predict the preparation destination without inspecting the caller operand."""
    # Partners have separate table entries and start on the next 16-byte boundary.
    b = (start + len(compiler) + 15) & ~15
    wallet_slot, = slots[start]
    partner_slot, = slots[b]
    if not (0x64e8ed8 <= wallet_slot < 0x64e8f80 and 0x64e8d68 <= partner_slot < 0x64e8e10):
        raise AssertionError()
    peer = body(im, b)
    extra = len(compiler)-237
    if not (len(peer) == 311+extra):
        raise AssertionError()
    if not (peer[:3] == bytes.fromhex("4889f8")):
        raise AssertionError()
    # Check the entire predicate in the other FDE. Compare the four u16
    # immediates separately because the peer holds the error code in DI.
    here = list(MD.disasm(compiler[13:56+extra], 13))
    there = list(MD.disasm(peer[3:46+extra], 3))
    tags = []
    for left, right in zip(here, there, strict=True):
        if not (left.mnemonic == right.mnemonic):
            raise AssertionError()
        if left.mnemonic == "mov" and left.op_str.startswith("ax, "):
            if not (right.op_str.startswith("di, ")):
                raise AssertionError()
            if not (left.operands[1].imm == right.operands[1].imm):
                raise AssertionError()
            tags.append(right.operands[1].imm)
        elif left.mnemonic == "je":
            if not (left.operands[0].imm == 92+extra and right.operands[0].imm == 50+extra):
                raise AssertionError()
        else:
            if not (left.bytes == right.bytes):
                raise AssertionError()
    if not (tags == [147, 21, 96, 144]):
        raise AssertionError()
    if not (peer[46+extra:71+extra] == bytes.fromhex("668938c34156534881ec980000004c89c34989c6488d7c2420")):
        raise AssertionError()
    (pos, k, predicted), second = operands(peer, b)[:2]
    if not ((pos, k) == (72+extra, 4) and predicted in helpers):
        raise AssertionError()
    if not (second == (122+extra, 9, 0x64e0ad8)):
        raise AssertionError()
    if not (im.relative()[second[2]] == 0x1536a90):
        raise AssertionError()
    return dict(start=b, end=b+len(peer), sha256=digest(peer), wallet_slot=wallet_slot,
                partner_slot=partner_slot, offset=pos, predicted=predicted)


def rebuild(im, obj):
    fixed, anchors = witnesses(im)
    root, helpers, helper_sites = preparations(im)
    variants = inputs(obj)
    slots = defaultdict(list)
    for slot, destination in im.relative().items():
        slots[destination].append(slot)
    unlinked, placed, rows = bytearray(), bytearray(), []
    counts = Counter()
    base, text = im.text_bytes()
    for a, end in sorted(im.fde_ends.items()):
        if end-a not in (237, 243) or not base <= a < end <= base+len(text):
            continue
        target = text[a-base:end-base]
        if target[:8] != variants["copy_32_40"][0][:8]:
            continue
        trials = [(name, compare(code, target, fields)) for name, (code, fields, _) in variants.items()
                  if len(code) == len(target)]
        winners = [name for name, result in trials if result["relocation_qualified"]]
        if not winners:
            continue
        name, = winners
        raw, fields, symbols = variants[name]
        flipped = ("copy_" if name.startswith("borrow_") else "borrow_") + name.split("_", 1)[1]
        if not (not dict(trials)[flipped]["relocation_qualified"]):
            raise AssertionError()
        peer = partner(im, a, raw, slots, helpers)
        actual = operands(target, a)
        pending, plan, linked = [], [], bytearray(raw)
        for role, f, sym, (p, k, observed) in zip(ROLES, fields, symbols, actual, strict=True):
            if not ((p, k) == (f["offset"], f["kind"])):
                raise AssertionError()
            edge = dict(role=role, symbol=sym, offset=p, kind=k, observed=observed)
            if role == "prepare":
                kind, predicted = 4, peer["predicted"]
                if not (predicted != root):
                    raise AssertionError()
            else:
                kind, predicted = fixed[role]
            if not (k == kind):
                raise AssertionError()
            struct.pack_into("<i", linked, p, predicted-a-p-4)
            if not (predicted == observed):
                raise AssertionError()
            edge.update(predicted=predicted)
            plan.append(edge)
        after = compare(linked, target, pending)
        if not (linked == target and after["raw_equal"]):
            raise AssertionError()
        # Preserve the result with only the nine shared links and show
        # why masking the preparation call cannot distinguish specializations.
        p = peer["offset"]+29
        if not (p == fields[1]["offset"]):
            raise AssertionError()
        partial = linked.copy()
        partial[p:p+4] = bytes(4)
        interim = compare(partial, target, [fields[1]])
        if not (interim["relocation_qualified"] and not interim["raw_equal"]):
            raise AssertionError()
        for alt in set(helpers)-{peer["predicted"]}:
            wrong = linked.copy()
            struct.pack_into("<i", wrong, p, alt-a-p-4)
            if not (compare(wrong, target, [fields[1]])["relocation_qualified"]):
                raise AssertionError()
            if not (not compare(wrong, target, [])["relocation_qualified"]):
                raise AssertionError()
        for e in plan:
            wrong = linked.copy()
            struct.pack_into("<i", wrong, e["offset"], e["predicted"]+8-a-e["offset"]-4)
            if not (not compare(wrong, target, pending)["relocation_qualified"]):
                raise AssertionError()
        # Invert the first condition and independently alter the first tag.
        if not (raw[13:15] == bytes.fromhex("66b8") and raw[20 if len(raw) == 237 else 23] == 0x75):
            raise AssertionError()
        for p in (15, 20 if len(raw) == 237 else 23):
            wrong = bytearray(target)
            wrong[p] ^= 1
            if not (not compare(raw, wrong, fields)["relocation_qualified"]):
                raise AssertionError()
        rows.append(dict(id=f"node115-fp-wallet-result-{a:x}", start=a, end=end, symbol=name,
                         target_body_sha256=digest(target), source_body_sha256=digest(linked),
                         source_offset=len(placed), compiler_sha256=digest(raw), plan=plan,
                         peer=peer, partial=interim, unlinked=dict(trials)[name], alternatives=trials, relocations=pending, comparison=after))
        counts.update(bytes=len(raw), before=dict(trials)[name]["raw_equal_bytes"],
                      partial=interim["raw_equal_bytes"], after=after["raw_equal_bytes"], placed=len(fields), exact=1)
        unlinked.extend(raw)
        placed.extend(linked)
    if not (len(rows) == 20 and len({r["symbol"] for r in rows}) == 13):
        raise AssertionError()
    if not ({r["plan"][1]["observed"] for r in rows} == set(helpers)-{root}):
        raise AssertionError()
    for key, first, skip in [("wallet_slot", 0x64e8ed8, 0x64e8f08), ("partner_slot", 0x64e8d68, 0x64e8d80)]:
        if not ({r["peer"][key] for r in rows} == set(range(first, first+21*8, 8))-{skip}):
            raise AssertionError()
    if not ((im.relative()[0x64e8f08], im.relative()[0x64e8d80]) == (0x3d37d70, 0x3d38530)):
        raise AssertionError()
    if not (counts == dict(bytes=4752, before=3984, partial=4692, after=4752, placed=200, exact=20)):
        raise AssertionError()
    print(dict(counts))
    print(Counter(r["symbol"] for r in rows))
    print("helper FDEs", len(helpers), "independent anchor", hex(root))
    print("rejected", 2*len(rows), "tag/branch changes,", counts["placed"], "shifted fields,", len(rows)*(len(helpers)-1), "wrong helpers")
    report = dict(target_sha256=TARGET, object_sha256=digest(obj), records=rows, anchors=anchors,
                  roles=ROLES, totals=counts, preparation_template=root, preparation_edges=helper_sites,
                  helpers=[helpers[a] for a in sorted(helpers)],
                  variants={s: dict(compiler_sha256=digest(code), relocations=f)
                            for s, (code, f, _) in sorted(variants.items())})
    return {"unlinked.bin": unlinked, "placed.bin": placed,
            "comparison.json": (json.dumps(report, sort_keys=True, separators=(",", ":"))+"\n").encode()}


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    im = load_image()
    if not (digest(im.blob) == TARGET):
        raise AssertionError()
    for name, value in rebuild(im, (args.build / "fields.o").read_bytes()).items():
        print(digest(value), name)
        if args.output:
            args.output.mkdir(exist_ok=True, parents=True)
            (args.output/name).write_bytes(value)
        else:
            if not ((HERE/name).read_bytes() == value):
                raise AssertionError()


if __name__ == "__main__":
    main()
