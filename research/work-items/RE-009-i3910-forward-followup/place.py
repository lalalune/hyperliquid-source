"""Narrow the masked operand proposals without consulting the original caller."""
from functools import lru_cache
import struct

import capstone
from extract import FORWARD, blind, digest, refs, require, spans, witnesses


def inspect(node):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    seen = {}

    @lru_cache(None)
    def outside(start):
        n = node.target.fdes[start]["end"] - start
        require(not any(start < b+k and b < start+n for b, (k, _) in spans.items()),
                "supporting FDE overlaps the measurement")
        return {ins.address-start: ins for ins in cs.disasm(node.target.body(start, n), start)}

    def call(start, off, output=False):
        insns = outside(start)
        at = insns[off]
        require(at.mnemonic == "call" and at.bytes[0] == 0xe8 and at.size == 5
                and at.operands[0].type == capstone.x86.X86_OP_IMM, "expected rel32 call")
        if output:
            for i, line in ((off+5, "xmm0, xmmword ptr [rax]"),
                            (off+8, "xmm1, xmmword ptr [rax + 0x10]")):
                require(insns[i].mnemonic == "movups" and insns[i].op_str == line,
                        "builder lost its two 16-byte loads")
        dst = at.operands[0].imm
        seen[hex(at.address)] = dict(base=hex(start), offset=off, to=hex(dst))
        return dst

    def refine(offset, choices, label):
        if offset == 90:
            field = dict(offset=offset, compiled=dict(function=refs.plain(label)))
            return witnesses(node)(FORWARD, field, choices)
        if offset == 228:
            require("7tx_hash" in label and "18EthereumTxEnvelope" in label, "transaction key")
            a, b = call(0x5601e50, 0x102d, True), call(0x5605ee0, 0xff5, True)
            return "two transaction builders", [v for v in choices if a == b == v]
        if offset == 369:
            require("9once_cell" in label and "11get_or_init" in label, "header cache")
            a, b = call(0x4305850, 0x87), call(0x41d5d90, 0x301)
            return "two cached header users", [v for v in choices if a == b == v]
        if offset == 388:
            require("16BlockAndReceipts" in label and "13drop_in_place" in label, "archive owner")
            owner = call(0x5828a30, 0x489)
            require(call(0x5828a30, 0x538) == owner, "primary cleanup")
            outer = (0x65, 0x12c, 0x14b, 0x156)
            shared = tuple(call(owner, i) for i in outer)
            require(shared == tuple(call(0x51c4ee0, i) for i in outer), "second owner")
            inner = (0x43, 0x10a, 0x129, 0x134)
            return "two owners and four cleanup calls", [
                v for v in choices if tuple(call(v, i) for i in inner) == shared]
        return "compiler", choices

    return refine, seen


def shallow(node, item, kind):
    """All same-size spans with identical fixed bytes. No recursive filtering."""
    if "undefined" in item:
        name = item["undefined"]
        return sorted(node.imports[name]) if kind == 9 else [node.plt[name]]
    raw = bytes.fromhex(item["body"])
    masks = [(o, 4) for o, *_ in item["fields"]]
    hits = [a for a in node.by_head[0][len(raw), b""]
            if refs.uc.same_code(raw, masks, node.target.body(a, len(raw)))]
    return sorted(p for a in hits for p in node.slots[a]) if kind == 9 else sorted(hits)


def put(buf, off, dst):
    struct.pack_into("<i", buf, off, dst - (FORWARD + off + 4))


def predict(elf, obj, plan, fill):
    node = blind(elf, fill)
    choose, seen = inspect(node)
    raw = bytes.fromhex(obj["body"])
    require((plan["symbol"], plan["start"], plan["compiler"]) == ("route", hex(FORWARD), raw.hex()),
            "compiler input")
    require(obj["section"] == ".text.route" and digest(raw) == obj["sha256"], "object source")
    n, offsets = spans[FORWARD]
    require(len(raw) == n == 406 and [f[0] for f in obj["fields"]] == offsets, "FDE and field extents")
    require(refs.uc.same_code(raw, [(i, 4) for i in offsets], node.target.body(FORWARD, n)),
            "fixed bytes")
    placed = bytearray(raw)
    picks = []
    for (off, kind, add, label), f in zip(obj["fields"], plan["fields"], strict=True):
        require((f["offset"], f["kind"], add) == (off, kind, -4), "operand geometry")
        require(raw[off:off+4] == bytes(4), "nonempty original displacement")
        require((kind == 4 and raw[off-1] == 0xe8) or (kind == 9 and raw[off-2:off] == b"\xff\x15"),
                "unexpected call")
        possible = [int(x, 16) for x in f["candidates"]]
        require(possible == sorted(set(possible)), "ambiguous count")
        item = obj["targets"][str(off)]
        shapes = shallow(node, item, kind)
        require(set(possible) <= set(shapes), "candidate inconsistent with raw code")
        rule, matches = choose(off, shapes, item.get("name", label))
        value, = matches
        require(value in possible, "evidence outside proposal")
        put(placed, off, value)
        picks.append(dict(offset=off, rule=rule, possible=len(possible), address=hex(value),
                          all_shapes=[hex(a) for a in shapes]))
    require([p["possible"] for p in picks] == [1, 33, 1, 4, 1, 1, 1, 7, 2, 1, 1], "search extent")
    return dict(placed=placed.hex(), choices=picks, witnesses=seen)


def compare(target, obj, plan):
    prediction = predict(target.elf, obj, plan, 0xcc)
    require(prediction == predict(target.elf, obj, plan, 0), "result depends on erased bytes")
    raw, placed = bytes.fromhex(obj["body"]), bytes.fromhex(prediction["placed"])
    expected = target.read(FORWARD, len(raw))
    require(placed == expected, "predicted forwarder")
    equal = sum(a == b for a, b in zip(raw, expected, strict=True))
    alternatives = extra = 0
    for pick, field in zip(prediction["choices"], plan["fields"], strict=True):
        off = pick["offset"]
        pick["before"] = raw[off:off+4].hex()
        pick["after"] = placed[off:off+4].hex()
        for proposal in pick["all_shapes"]:
            if proposal == pick["address"]:
                continue
            damaged = bytearray(placed)
            put(damaged, off, int(proposal, 16))
            require(damaged != expected, "false destination accepted")
            if proposal in field["candidates"]:
                alternatives += 1
            else:
                extra += 1
    require((alternatives, extra) == (42, 4), "wrong number of false candidates")
    for off in range(len(raw)):
        damaged = bytearray(placed)
        damaged[off] ^= 1
        require(damaged != expected, "single-byte corruption")
    prediction.update(target=digest(expected), original_equal=equal, fixed=len(raw)-4*len(plan["fields"]),
                      alternatives=alternatives, extra=extra, byte_mutations=len(raw))
    return prediction
