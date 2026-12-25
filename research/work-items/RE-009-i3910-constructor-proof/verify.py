#!/usr/bin/env python3
"""#115 only. Rebuild the 13 fields and two exception records before comparison."""
from copy import deepcopy
from io import BytesIO
import json
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

from layout import HERE, OLD, POINT, ERASED, RPC, check, infer, alternatives
from evidence import file_index, prepare, support, patch, unwind_translation
from survey import ELF, TARGET, GROUP, SIZE, sha, predict, independent_widths

assert __debug__


def rejects(call, *args):
    try:
        call(*args)
    except (AssertionError, KeyError, ValueError):
        return
    raise AssertionError("accepted a negative control for " + call.__name__)


def cases(shapes, node, rows):
    opened, released, group = shapes
    ev = predict(node, opened, released)
    pair = infer(rows, ev["labelled"], ev["unordered"])
    translations = {k: unwind_translation(row["roots"], ev, pair) for k, row in rows.items()}
    fixed, slots = support(node, ev)
    release = ev["release_inference"]
    bases = fixed | {280: release["numbers"], 295: release["txs"]}
    all_bases = bases | {39: pair[0], 60: pair[1]}
    assert len(fixed) == 9 and len(bases) == 11 and len(all_bases) == 13
    partial, inferred = (patch(group, b, False) for b in (fixed, bases))
    final = patch(group, all_bases, True)
    assert final[30:35] == bytes.fromhex("be15000000") and final[51:56] == bytes.fromhex("be16000000")
    return ev, translations, slots, all_bases, (bytes.fromhex(group["body"]), partial, inferred, final)


def controls(image, node, shapes, rows, doc, result):
    ev = result[0]
    anchors, pair = ev["labelled"], ev["unordered"]
    for a, n in node.spans.items():
        for where, width in [(a, n), (a-1, 2), (a+n-1, 2)]:
            rejects(node.read, where, width)
    for label in anchors:
        rejects(infer, rows, anchors | {label: anchors[label]+1}, pair)
    rejects(infer, rows, anchors, pair[:1])
    rejects(infer, rows, anchors, [pair[0]]*2)
    # A model with both unobserved labels swapped still satisfies spacing.
    # One disagreeing erased witness must be sufficient to stop prediction.
    for k in rows:
        changed = deepcopy(rows)
        roots = changed[k]["roots"]
        roots["TXS"], roots["NUMBERS"] = roots["NUMBERS"], roots["TXS"]
        rejects(infer, changed, anchors, pair)
        for section in ("fde", "lsda"):
            shifted = deepcopy(rows[k]["roots"])
            shifted["TXS"][section] += 1
            rejects(unwind_translation, shifted, ev, tuple(result[3][x] for x in (39, 60)))
    # Without the compiler labels a simultaneous swap is an exact symmetry
    # of the six offsets and both exception projections. Acknowledge the
    # ambiguity explicitly. The ET_REL root labels disallow this relabeling.
    changed = deepcopy(rows)
    for row in changed.values():
        roots = row["roots"]
        roots["TXS"], roots["NUMBERS"] = roots["NUMBERS"], roots["TXS"]
    swapped = infer(changed, anchors, pair)
    assert swapped == (result[3][60], result[3][39])
    for row in changed.values():
        unwind_translation(row["roots"], ev, swapped)
    bad = deepcopy(doc)
    bad["builds"].update(changed)
    rejects(check, bad)
    print("both permutations preserve unlabeled text and unwind offsets, simultaneous relabel fails ET_REL roots")
    bad = deepcopy(doc)
    row = bad["builds"]["result/writer-bin"]
    group = row["roots"]["GROUP"]["symbols"][0]
    refs = row["sections"][str(group)]["object"][2]
    refs[0], refs[1] = refs[1], refs[0]
    rejects(check, bad)
    bad = deepcopy(doc)
    unit = next(v for v in bad["builds"][ERASED[0]]["units"].values() if "ir" in v)
    unit["ir"]["thin-lto-after-pm"].reverse()
    rejects(check, bad)
    # Also corrupt a disjoint selector and one router's GOT key on a shadow copy.
    for address, fn in ((0x51d04e1-7, predict), (anchors["ACCOUNTS"]+0x255, support)):
        altered = bytearray(node.image)
        i = file_index(ELFFile(BytesIO(image)), address, 1)
        altered[i] ^= 1
        other = type(node)(bytes(altered), node.spans)
        if fn is predict:
            rejects(fn, other, *shapes[:2])
        else:
            rejects(fn, other, predict(other, *shapes[:2]))
    print("rejected reads crossing any hidden span, four shifted anchors, missing/tied candidates")
    print("rejected each contradictory erased witness, six shifts of linked unwind spans, wrong IR and RELA order")
    print("rejected changed blocks selector and independent GOT operand")


def compare(image, shape, bases, variants, frames):
    # First read of any removed span. A mismatch cannot select a different model.
    elf = ELFFile(BytesIO(image))
    checks = {}
    final = variants[-1]
    for addr, candidate in {GROUP: final, **frames}.items():
        n = len(candidate)
        p = file_index(elf, addr, n)
        target = image[p:p+n]
        assert target == candidate and not target == image[p+1:p+1+n]
        assert target != candidate[:-1] and target != candidate[1:]
        for i in range(n):
            changed = bytearray(candidate)
            changed[i] ^= 1
            assert changed != target
        checks[addr] = dict(size=n, predicted=sha(candidate), target=sha(target))
        print(f"0x{addr:x}", n, "of", n, "equal", sha(candidate))
    for k in bases:
        for move in (-1, 1):
            assert patch(shape, bases | {k: bases[k]+move}, True) != final
    swaps = {}
    for a, b in ((39, 60), (280, 295)):
        other = patch(shape, bases | {a: bases[b], b: bases[a]}, True)
        assert other != final
        swaps[a] = dict(sha256=sha(other), mismatches=[i for i in range(SIZE) if other[i] != final[i]])
    equal = [sum(x == y for x, y in zip(code, final, strict=True)) for code in variants]
    assert equal == [280, 310, 318, 326]
    print("raw, nine, eleven and thirteen fields", equal, "of", SIZE)
    print("rejected 442 individual byte flips, shifted and truncated spans, 26 shifted bases and both pair swaps")
    return dict(checks=checks, swaps=swaps, equal=equal)


def run():
    image = ELF.read_bytes()
    assert sha(image) == TARGET
    print("Linux x86-64 node #115", TARGET)
    print("Capstone", capstone.__version__, "pyelftools", elftools.__version__)
    doc = json.loads((HERE/"links.json").read_text())
    shapes = check(doc)
    rows = {k: doc["builds"][k] for k in ERASED}
    answers = []
    for fill in (0, 0xcc):
        node, aux = prepare(image, shapes[-1], fill)
        answers.append((cases(shapes, node, rows), aux))
    assert answers[0] == answers[1]
    result, frames = answers[0]
    ev, translations, slots, bases, variants = result
    print("held out", [(hex(k), n) for k, n in node.spans.items()], "fills 00 cc agree")
    print("candidate roles from", *rows)
    print("13 bases", " ".join(f"{off:#x}={b:#x}" for off, b in sorted(bases.items())))
    print("fixed result", sha(variants[-1]))
    # Check earlier partial predictions only after our reconstruction is fixed.
    assert variants[1] == bytes.fromhex((POINT/"placed.hex").read_text())[3505:]
    assert variants[2] == bytes.fromhex((OLD/"inferred.hex").read_text())
    independent_widths(node, ev)
    assessments = alternatives(doc["builds"], ev["labelled"], ev["unordered"])
    allowed = []
    for k, res in assessments.items():
        if res["state_ok"] and res["archive_ok"]:
            assert res["pair"] == [bases[39], bases[60]]
            allowed.append(k)
        print(k, "archive", res["archive_ok"], "EVM", res["state_ok"])
    assert set(allowed) == set(ERASED) | {"result/private-bin", "result/private-reverse-bin",
                                       "result/writer-bin", "clean/writer-bin"}
    print("7 compatible linked projections among 20 with six static labels")
    print("cut control tracks both unnamed openers through the same compiler symbols")
    controls(image, node, shapes, rows, doc, result)
    comparison = compare(image, shapes[-1], bases, variants, frames)
    return dict(target=TARGET, labelled=ev["labelled"], unordered=ev["unordered"], release=ev["release_inference"],
                translations=translations, assessments=assessments, slots=slots, bases=bases,
                comparison=comparison), variants[-1], frames


if __name__ == "__main__":
    assert sys.argv[1:] in ([], ["--record"])
    record, code, aux = run()
    for key, text in {"comparison.json": json.dumps(record, indent=2)+"\n",
                      "placed.hex": code.hex()+"\n",
                      "unwind.hex": "".join(v.hex() for v in aux.values())+"\n"}.items():
        if sys.argv[1:]:
            (HERE/key).write_text(text)
        else:
            assert (HERE/key).read_text() == text
    print("PASS conditional placement, no unresolved field or mask in this comparison")
