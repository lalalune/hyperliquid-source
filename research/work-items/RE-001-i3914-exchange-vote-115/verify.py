"""Static RE-001 #3914 comparison of the #115 exchange vote tracker."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

START, END = 0x28B02B0, 0x28B1AA9
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT = {0x64DF508: ("memcpy", "memcpy"), 0x64E6AC0: ("stake_has", 0x37141b0),
       0x64DFB50: ("memcmp", "memcmp"), 0x64DF4A0: ("je_sdallocx", 0x635de30),
       0x64DF520: ("panic_const_add_overflow", 0x1681da0),
       0x64DF848: ("panic_const_sub_overflow", 0x1681e40),
       0x64DF830: ("unwrap_failed", 0x1680c10), 0x64DF4C0: ("panic_in_cleanup", 0x1680cab)}


def check(ok, what):
    if not ok:
        raise ValueError(what)


ACTION = {0x2936420: "Clone5clone", 0x2937A80: "PartialEq2eq", 0x1D68EC0: "Ord3cmp"}


def fields(raw, refs):
    offsets = set()
    for pos, kind, add, _ in refs:
        check(kind in (2, 4, 9) and add == -4 and pos >= 0 and
              raw[pos:pos+4] == bytes(4), "relocation")
        offsets.update(range(pos, pos+4))
    check(len(offsets) == 4 * len(refs), "overlapping relocations")
    return offsets


def imports(image):
    rel = image.secs[".rela.dyn"]
    records = image.data[rel["offset"]:rel["offset"]+rel["size"]]
    check(rel["size"] % 24 == 0 and len(records) == rel["size"], "truncated .rela.dyn")
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    for slot, (_, expected) in GOT.items():
        if isinstance(expected, int):
            check(image.slots[slot] == hex(expected), "relative slot")
        else:
            info, = [i for a, i, add in struct.iter_unpack("<QQq", records) if a == slot and not add]
            check(info & 0xffffffff == 6 and symbols[info >> 32][0] == expected, "import")


def scan(raw, refs=None):
    # Record register loads in linear instruction order, without inferring a CFG.
    node = refs is None
    if not node:
        fields(raw, refs)
    pending = {p: (k, s) for p, k, _, s in refs or []}
    loaded, calls = {}, []
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    code = list(decoder.disasm(raw, 0))
    check(sum(i.size for i in code) == len(raw), "decode")
    for i in code:
        for reg in i.regs_access()[1]:
            loaded.pop(i.reg_name(reg).rstrip("dwb"), None)
        load = i.mnemonic == "mov" and "[rip" in i.op_str
        if not load and i.mnemonic != "call":
            continue
        if i.op_str in ("r12", "r15"):
            check(i.op_str in loaded, "missing memcpy load")
            calls.append((i.address, i.op_str, loaded[i.op_str]))
            continue
        direct = i.bytes[:-4] == b"\xe8"
        check(direct or load or i.bytes[:-4] == b"\xff\x15", "call encoding")
        end = i.address + i.size
        if node:
            value = START + end + int.from_bytes(i.bytes[-4:], "little", signed=True)
            check(direct == (value not in GOT), "call slot")
        else:
            kind, value = pending.pop(end-4)
            check(kind == (4 if direct else 9), "call relocation")
        if load:
            reg = i.op_str.split(",")[0]
            check(reg in ("r12", "r15") and value == (0x64df508 if node else "memcpy"), "load")
            loaded[reg] = value
        else:
            calls.append((i.address, "direct" if direct else "slot", value))
    check(node or (len(pending) == 4 and all(k == 2 for k, _ in pending.values())), "data")
    check(len(calls) == 65, "call count")
    return calls


def check_search(image, obj, dests):
    # The caller's two membership checks and entry's search share one node FDE.
    entry, search, cmp_addr = 0x2dbb700, 0x24c7fa0, 0x24a8b30
    nested = obj["nested"]
    member = obj["helpers"][dests[search]]
    check(member == nested["entry_search"], "distinct search implementations")
    refs = obj["helpers"][dests[entry]][1]
    check(any((o, k, a) == (46, 4, -4) and "16binary_search_by" in s
              for o, k, a, s in refs), "entry search field")
    for base, dest, positions in [(entry, search, [46]), (search, cmp_addr, [67, 202, 238, 347, 384])]:
        for pos in positions:
            at = base + pos
            call = image.body(at-1, 5)
            check(call[0] == 0xe8 and at+4+int.from_bytes(call[1:], "little", signed=True) == dest,
                  "search destination")
    check([f[:3] for f in member[1]] == [[p, 4, -4] for p in (67, 202, 238, 347, 384)]
          and all("10search_cmp" in f[3] for f in member[1]), "query comparator")
    body, refs = nested["comparator"]
    raw = bytes.fromhex(body)
    target = image.body(cmp_addr, image.fdes[cmp_addr]["end"] - cmp_addr)
    mask = fields(raw, refs)
    diff = sum(x != y and i not in mask for i, (x, y) in enumerate(zip(raw, target)))
    return dict(source=len(raw), target=len(target), fields=len(refs), differing_overlap=diff)


def check_drop(image, obj, dests):
    addr, child = 0x29329b0, 0x2933720
    name = dests[addr]
    raw, refs = obj["helpers"][name]
    check(len(bytes.fromhex(raw)) == 779 and len(refs) == 32, "outer drop")
    callee = name.removeprefix(".text.").replace("16VoteGlobalAction", "21ValidatorL1VoteAction")
    check(any(p == 562 and k == 4 and n.removeprefix(".text.") == callee for p, k, _, n in refs),
          "validator drop relocation")
    branch = image.body(addr+561, 5)
    check(branch[0] == 0xe9 and addr+566+int.from_bytes(branch[1:], "little", signed=True) == child,
          "validator tail jump")
    inner, refs = obj["nested"]["validator_drop"]
    body = bytes.fromhex(inner)
    target = image.body(child, image.fdes[child]["end"] - child)
    mask = fields(body, refs)
    check(len(body) == len(target) == 82 and len(refs) == 3 and
          all(i in mask or x == y for i, (x, y) in enumerate(zip(body, target))), "inner drop")
    return dict(address=hex(child), bytes=len(body), fields=len(refs))


def check_support(image, obj, dests):
    # Independently audit the two copy calls, the two insertion paths and
    # the occupied-entry panic edge. Neither PC32 data reference is placed.
    base = 0x2421da0
    raw, refs = obj["helpers"][dests[base]]
    check(len(bytes.fromhex(raw)) == 415 and len(refs) == 7, "support extent")
    by_offset = {off: (kind, name) for off, kind, _, name in refs}
    for pos, kind, role, dest in (
        (143, 9, "memcpy", 0x64df508), (208, 4, "10insert_mut", 0x24ba4d0),
        (241, 9, "memcpy", 0x64df508), (257, 4, "12insert_entry", 0x26d93a0),
        (411, 9, "expect_failed", 0x64df770),
    ):
        opcode = b"\xe8" if kind == 4 else b"\xff\x15"
        check(pos in by_offset and by_offset[pos][0] == kind and role in by_offset[pos][1],
              "support role")
        call = image.body(base + pos - len(opcode), len(opcode)+4)
        check(call[:-4] == opcode and base+pos+4+int.from_bytes(call[-4:], "little", signed=True)
              == dest, "support destination")
    check(image.slots[0x64df770] == "0x1680bd0" and
          [p for p, k, _, _ in refs if k == 2] == [393, 400], "support panic")


def compare(image, node_calls, obj):
    calls = scan(bytes.fromhex(obj["body"]), obj["fields"])
    rows, names, dests = [], {}, {}
    for (x, a, dst), (y, b, name) in zip(node_calls, calls, strict=True):
        check(a == b or dst == 0x64df508, "form")
        if dst in GOT:
            check(name.endswith(GOT[dst][0]), "slot role")
        elif dst == 0x63f0a50:
            check(name == "_Unwind_Resume", "resume")
        else:
            check(dst in image.fdes and name in obj["helpers"], "direct helper")
        check(names.setdefault(name, dst) == dst and dests.setdefault(dst, name) == name, "pairing")
        rows.append([x, a, y, b, hex(dst), name])
    check(len(names) == 32 and len(obj["helpers"]) == 23, "destinations")
    helpers = {}
    for name, (body, refs) in obj["helpers"].items():
        dst = names[name]
        if dst in ACTION:
            check(name.endswith(ACTION[dst]), "action role")
        raw = bytes.fromhex(body)
        target = image.body(dst, image.fdes[dst]["end"] - dst)
        mask = fields(raw, refs)
        diff = sum(x != y and i not in mask for i, (x, y) in enumerate(zip(raw, target)))
        helpers[hex(dst)] = dict(source=len(raw), target=len(target), fields=len(refs),
                                 differing_overlap=diff, matches=len(raw) == len(target) and not diff)
    check_support(image, obj, dests)
    quorum = 0x28a9b70
    body, refs = obj["helpers"][dests[quorum]]
    check(helpers[hex(quorum)]["matches"], "quorum body")
    roles = {pos: (kind, name) for pos, kind, _, name in refs}
    check(roles[236] == (4, "sets_has_quorum") and roles[486][0] == 9
          and roles[486][1].endswith("9ext_share"), "quorum rules")
    for offset, opcode, destination in [(235, b"\xe8", 0x36c7f70), (484, b"\xff\x15", 0x64e0160)]:
        at = quorum + offset
        call = image.body(at, len(opcode)+4)
        check(call[:-4] == opcode and at+len(call)+int.from_bytes(call[-4:], "little", signed=True)
              == destination, "rule destination")
    check(image.slots[0x64e0160] == "0x14cf1d0", "second rule slot")
    return dict(calls=rows, helpers=helpers, validator_drop=check_drop(image, obj, dests),
                search_comparator=check_search(image, obj, dests))


def report(image, candidate, control):
    check(image.fdes[START]["end"] == END, "boundary")
    imports(image)
    raw = image.body(START, END-START)
    calls = scan(raw)
    check(len(bytes.fromhex(candidate["body"])) == 6201 and candidate["body"] == control["body"], "caller")
    positive = compare(image, calls, candidate)
    negative = compare(image, calls, control)
    check(sum(v["matches"] for v in positive["helpers"].values()) == 19 and
          positive["helpers"]["0x2421da0"]["matches"], "helper count")
    check(positive["search_comparator"] == dict(source=3696, target=3696, fields=40, differing_overlap=0)
          and negative["search_comparator"]["source"] == 3722, "ordering control")
    for dst in ACTION:
        check(positive["helpers"][hex(dst)]["matches"] and
              not negative["helpers"][hex(dst)]["matches"], "action control")
    return dict(target_body_sha256=sha256(raw).hexdigest(), target=END-START, source=6201,
                target_sites=len(image.frame(START)["sites"]), source_sites=len(candidate["sites"]),
                candidate=positive, control=negative)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    cases = [json.loads((HERE/name).read_bytes()) for name in ("ordered.json", "control.json")]
    if args.rebuild:
        sys.path.insert(0, str(HERE))
        from build import compile_case
        baseline = compile_case(ROOT)
        outer, = [s for s in baseline["helpers"] if "13drop_in_place" in s and s.endswith("16VoteGlobalActionEBK_")]
        inner = outer.removeprefix(".text.").replace("16VoteGlobalAction", "21ValidatorL1VoteAction")
        check(len(bytes.fromhex(baseline["helpers"][outer][0])) == 759, "inline control")
        baseline["helpers"][outer] = cases[0]["helpers"][outer]
        baseline["nested"]["validator_drop"] = cases[0]["nested"]["validator_drop"]
        check(baseline == cases[0], "unexpected effect of outlining")
        for order in (True, True, False):
            check(compile_case(ROOT, order, inner) == cases[0 if order else 1], "rebuild")
    check(bytes.fromhex(cases[0]["body"]) == (HERE/"add.bin").read_bytes(), "body")
    result = report(uc.load_target(), *cases)
    check(result == json.loads((HERE/"records.json").read_bytes()), "report")
    print("exchange vote: 6201 vs 6137, 65 calls, 19/23 helpers outside relocation fields")


if __name__ == "__main__":
    main()
