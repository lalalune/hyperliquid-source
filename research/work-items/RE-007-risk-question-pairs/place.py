"""Predict seven rmp-serde sequence writers' RELA fields from outside code."""
import json
from pathlib import Path
import struct
import sys

import capstone

PACKETS = Path("research/work-items")
sys.path.insert(0, str(PACKETS / "RE-007-node115-risk-question-entry"))
import verify as elf

MEASURED = {0x4151ca0, 0x4138f30, 0x413f570, 0x415b170, 0x415e620, 0x412d100, 0x413e790}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def witness(t, start, size):
    check(t.fde_extent(start) == size and start not in MEASURED, "outside FDE")
    code = t.read(start, size)
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    fields = []
    end = start
    for ins in dis.disasm(code, start):
        end = ins.address + ins.size
        if ins.mnemonic != "call" and "rip" not in ins.op_str:
            continue
        kind = 4 if ins.bytes[0] == 0xe8 else 9 if ins.bytes[:2] == b'\xff\x15' else 2
        check(kind != 2 or (ins.mnemonic == "lea" and "rip" in ins.op_str), "unexpected operand")
        dest = end + struct.unpack_from("<i", ins.bytes, ins.size-4)[0]
        fields.append((kind, dest))
    check(end == start+size, "incomplete disassembly")
    print("outside", hex(start), size, elf.sha(code), *(hex(a) for _, a in fields))
    return fields


def roles(t):
    # Both map writers have one extra iterator call. Value serializers vary.
    a, b = [witness(t, va, 2120) for va in (0x4160910, 0x4172540)]
    check(len(a) == len(b) == 27 and [i for i in range(27) if a[i] != b[i]] == [2, 8, 14],
          "pair consensus")
    pair = [x for i, x in enumerate(a) if i != 2]
    pair[7] = pair[13] = None
    direct = witness(t, 0x4133340, 589)
    check(len(direct) == 12 and direct == witness(t, 0x41614a0, 589), "direct consensus")
    owned = witness(t, 0x4130260, 767)
    check(len(owned) == 13 and owned[1] == owned[2] == owned[5] == owned[6] == direct[4]
          and owned[0] == pair[10] and owned[-6:] == direct[-6:], "owned sequence")
    buffered = [owned[0], direct[1], direct[2], owned[1], owned[2], owned[3], *direct[6:]]
    return buffered, pair


def child(t, funcs, name, caller, alternatives):
    body, fields = funcs[name.removeprefix(".text.")]
    hits = []
    for va in sorted(t._fdes[0]):
        if not 0x3bf6950 <= va < 0x6400000 or va in MEASURED or t.fde_extent(va) != len(body):
            continue
        if elf.bp.compare(body, t.read(va, len(body)), elf.strip(fields))["relocation_qualified"]:
            hits.append(va)
    print("child", len(body), elf.sha(body), *(hex(x) for x in hits))
    ranked = sorted((abs(va-caller), va) for va in hits)
    check(ranked and (len(ranked) == 1 or ranked[0][0] < ranked[1][0]), "unique nearest child")
    alternatives.extend(h for _, h in ranked[1:])
    return 4, ranked[0][1]


def main():
    t = elf.Target()
    print("node #115", elf.TARGET_SHA256, "capstone", capstone.__version__)
    buffered, pair = roles(t)
    seen = set()
    total = count = 0
    for slug, build, crate in zip(("set-rmp", "outcome-pairs", "question-pairs"), sys.argv[1:],
                                  ("risk_set_rmp", "risk_outcome_pairs", "risk_set_rmp"), strict=True):
        funcs = {}
        for obj in sorted((Path(build)/"release/deps").glob(f"{crate}-*.{crate}.*.rcgu.o")):
            funcs.update(elf.functions(obj.read_bytes()))
        packet = PACKETS / ("RE-007-risk-" + slug)
        report = json.loads((packet/"records.json").read_text())
        check(report["target_sha256"] == elf.TARGET_SHA256, "digest")
        assignments = {}
        for rec in report["records"]:
            va = rec["start"]
            if va not in MEASURED:
                continue
            body, rel = funcs[rec["symbol"]]
            check(va not in seen and elf.sha(body) == rec["source_body_sha256"]
                  and len(body) == t.fde_extent(va), "body")
            seen.add(va)
            expected = pair.copy()
            if slug == "set-rmp":
                expected = buffered
            elif len(rel) == 19:
                # Newtype key. The compiler inlines two tuple headers.
                expected = [pair[i] for i in (0,1,2,17,4,5,7,8,11,13,14,17,18,19,20,21,22,23,25)]
            elif len(rel) == 26 and rel[7]["symbol"] == rel[5]["symbol"]:
                expected[7], expected[13] = pair[5], pair[11]
            placed = bytearray(body)
            twins = {}
            for f, binding in zip(rel, expected, strict=True):
                pos, name = f["offset"], f["symbol"]
                kind, addr = binding if binding else child(t, funcs, name, va, twins.setdefault(pos, []))
                check((kind, 4, -4) == (f["kind"], f["width"], f["addend"]), "RELA")
                check(assignments.setdefault(name, addr) == addr, "symbol consistency")
                struct.pack_into("<i", placed, pos, addr - 4 - va - pos)
            target = t.read(va, len(body))
            check(placed == target, f"wrong placement {va:x}")
            for f in rel:
                wrong = bytearray(placed)
                i = f["offset"]
                struct.pack_into("<i", wrong, i, struct.unpack_from("<i", placed, i)[0]+8)
                check(wrong != target, "shift")
            for pos, others in twins.items():
                for other in others:
                    wrong = bytearray(placed)
                    struct.pack_into("<i", wrong, pos, other - 4 - va - pos)
                    check(wrong != target, "wrong twin")
                    print("rejected twin", hex(other), "at", hex(va+pos))
            if slug != "set-rmp":
                first, second = (6,9) if len(rel) == 19 else (7,13)
                x, y = [rel[i]["offset"] for i in (first,second)]
                wrong = bytearray(placed)
                struct.pack_into("<i", wrong, x, struct.unpack_from("<i", placed, y)[0]+y-x)
                check(wrong != target, "substituted buffered callee")
            print("placed", hex(va), len(body), elf.sha(placed), "shift controls", len(rel))
            total += len(body)
            count += len(rel)
    check(seen == MEASURED, "incomplete set")
    print(len(seen), "FDEs", total, "bytes", count, "placements")


if __name__ == "__main__":
    main()
