"""Post-reveal tests of disjoint ownership evidence. Preserve the first trial."""
from copy import deepcopy
import json

import capstone as cs

from inputs import HERE, check, sha, u
from predict import SHOW, SPAWN, WAIT, PAIRS, place, frame, one


def no_padding(record):
    return dict(record, cfa=u.trimmed(bytes.fromhex(record["cfa"])).hex())


def peers(s, model):
    raw = bytes.fromhex(model["raw"])
    check(sha(raw) == model["sha256"], "ownership compiler hash")
    hits = s.matches(raw, [f[0] for f in model["fields"]])
    check(all(no_padding(frame(s.t, a)) == no_padding(model["unwind"]) for a in hits),
          "ownership peer frames")
    return hits


def reference(s, units):
    # Two otherwise identical 115-byte bodies carry distinct +18 symbols.
    # The nonunwinding and non-address-taken builds provide separate controls.
    b = units["borrow-1"]
    p = 0x1535fd0
    check(s.c[SHOW]["raw"] == b["string"]["raw"] and
          len(bytes.fromhex(units["ownership-1"]["short"]["raw"])) == 94, "display controls")
    other = peers(s, b["reference"])
    check(len(other) == 18, "reference display cohort")
    functions = [("spawn", SPAWN), ("wait", WAIT), ("plain", SPAWN)]
    for key, a in functions:
        m = b[key]
        check(m["raw"] == s.c[a]["raw"] and [f[:3] for f in m["fields"]] == s.c[a]["fields"] and
              no_padding(m["unwind"]) == no_padding(s.frame_proof[a]), "shell compiler body")
        symbol = b["string" if key == "plain" else "reference"]["symbol"]
        check(m["fields"][0][3] == symbol, "shell reference symbol")
        earlier = units["shell-1"][key]
        check([i for i, (x, y) in enumerate(zip(bytes.fromhex(m["raw"]), bytes.fromhex(earlier["raw"]),
                                                strict=True)) if x != y] == [70, 92],
              "retained error drop changes argument passing")
        check(s.sites(bytes.fromhex(m["literals"]["52"])) == [s.choices[a][52][0]], "compiler literal")
    # rsp+72 is written once, read as a pointer to a 24-byte value, then
    # passed by address on both error arms and to the later inline logger.
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    entries = {i.address-p: (i.mnemonic, i.op_str) for i in md.disasm(s.body(p), p)}
    slot = {k: pair for k, pair in entries.items() if "[rsp + 0x48]" in pair[1]}
    check(slot == {508: ("mov", "qword ptr [rsp + 0x48], rax"),
                   536: ("mov", "rax, qword ptr [rsp + 0x48]"),
                   723: ("lea", "rdi, [rsp + 0x48]"),
                   831: ("lea", "rdi, [rsp + 0x48]"),
                   1317: ("lea", "rax, [rsp + 0x48]")} and
          entries[541] == ("movups", "xmm0, xmmword ptr [rax + 8]") and
          entries[1322] == ("mov", "qword ptr [rsp + 0xa0], rax") and
          entries[1337] == ("mov", "qword ptr [rsp + 0xa8], rax") and
          s.dest(p, 729) == SPAWN and s.dest(p, 837) == WAIT and
          s.dest(p, 1361) == s.choices[SPAWN][62][0], "saved argument usage")
    # A different arm formats a String at the other level of indirection.
    keys = [347, 439, 1175, 1333]
    choice = one((s.dest(p, k, "rip") for k in keys), "same parent reference formatter")
    check(choice in other and s.dest(p, 54, "rip") == SHOW and
          s.dest(choice, 19, "rip") == s.choices[SHOW][16][0], "same padding method")
    return choice, dict(reference=hex(choice), copies=list(map(hex, other)),
                        direct_counterexample=hex(SHOW), parent=hex(p),
                        calls=keys, slot={str(k): list(v) for k, v in slot.items()})


def release(s, units):
    shapes = {"pairs": (49, 145), "rows": (49, 145), "guard": (49, 144), "iterator": (65, 144)}
    symbols = set()
    source = units["ownership-1"]
    for n in (1, 3, 8):
        entries = units["ownership-"+str(n)]
        for key, ks in shapes.items():
            obj = entries[key]
            check(obj["raw"] == source[key]["raw"], "layout profile stability")
            names = {off: name for off, _, _, name in obj["fields"]}
            symbols.update(names[k] for k in ks)
        pair = entries["pairs"]
        check(pair["raw"] == s.c[PAIRS]["raw"] and
              [f[:3] for f in pair["fields"]] == s.c[PAIRS]["fields"] and
              pair["unwind"] == s.frame_proof[PAIRS], "vector compiler body and frame")
    check(len(symbols) == 1 and "Row" in next(iter(symbols)), "model row symbol")
    check(len(bytes.fromhex(source["alternate_dispatch"]["raw"])) == 527, "alternate projection")
    # Only the two Vec-shaped owners are transferred. The independent guard
    # provides a second witness, and the same projection's input iterator
    # disproves a universal rule across all Rust owners of the same layout.
    projection = s.dest(0x2698000, 1221)
    guard = one(peers(s, source["guard"]), "projection destination guard")
    rows = one(peers(s, source["rows"]), "Vec of unprefixed rows")
    iterator = one(peers(s, source["iterator"]), "map iterator")
    check(s.dest(projection, 488) == guard and
          s.dest(projection, 404) == s.dest(projection, 496) == iterator and
          s.row["guard"]["body"] == source["guard"]["raw"] and
          s.row["iterator"]["body"] == source["iterator"]["raw"], "linked projection pair")
    select = one((s.dest(a, k) for a, key in ((rows, "rows"), (guard, "guard"))
                  for k in shapes[key]), "two independent row owners")
    alternate = one((s.dest(iterator, k) for k in shapes["iterator"]), "map counterexample")
    check(s.normalized(select).hex() == s.row["guard_drop"]["body"] and
          s.normalized(alternate).hex() == s.row["row"]["body"] and
          s.dest(projection, 273) == s.dest(projection, 464) == alternate and
          alternate == s.choices[PAIRS][49][0], "row alternatives")
    copies = s.cohort(select)
    check(len(copies) == 2 and len(s.cohort(alternate)) == 2, "duplicate row families")
    return select, dict(chosen=hex(select), copies=list(map(hex, copies)),
                        model=next(iter(symbols)), owners=[hex(guard), hex(rows)],
                        iterator=hex(iterator), projection=hex(projection),
                        disagreeing_target=hex(alternate), other_family=list(map(hex, s.cohort(alternate))))


def refine(s, bodies, plan):
    units = json.loads((HERE/"owners.json").read_bytes())["sections"]
    adapter, info = reference(s, units)
    row, owners = release(s, units)
    report = dict(reference=info, row=owners, fields={})
    new = dict(bodies)
    for a in (SPAWN, WAIT, PAIRS):
        fields = deepcopy(plan["code"][hex(a)]["fields"])
        affected = (49, 145) if a == PAIRS else (18,)
        target = row if a == PAIRS else adapter
        extra = owners["copies"] if a == PAIRS else info["copies"]
        for f in fields:
            if f["offset"] in affected:
                candidates = set(f["alternatives"] + [f["destination"]] + extra)
                f["alternatives"] = sorted(candidates-{hex(target)}, key=lambda p: int(p, 16))
                f["destination"] = hex(target)
                f["displacement"] = target + f["addend"] - a - f["offset"]
                f["rule"] = ("Vec and projection guard agree, iterator dissents" if a == PAIRS else
                             "saved command reference and inline error of the same parent")
        new[a] = place(a, bytes.fromhex(s.c[a]["raw"]), fields)
        report["fields"][hex(a)] = fields
    return new, report
