#!/usr/bin/env python3
"""Retrospective comparison of the RPC constructor, never executable input."""
from copy import deepcopy
from itertools import permutations, product
import json
import struct
import sys

from elftools.elf.elffile import ELFFile
import capstone
import elftools

from model import POINT, compiler_shapes, matches, sym_at, validate
from survey import ELF, GROUP, HERE, SIZE, TARGET, Hidden, blocked, by_writer, independent_widths, learn, predict, sha, word

assert __debug__
FIELDS = (0x27, 0x3c, 0x118, 0x127)
MASK = {off+i for off in FIELDS[:2] for i in range(4)}


def rejects(method, *args):
    try:
        method(*args)
    except (AssertionError, ValueError):
        return
    raise ValueError(f"{method.__name__} accepted negative control")


def controls(evidence):
    drops = evidence["releases"]
    writer = evidence["writer"]
    training = [(pc, r) for pc, r in drops.items() if r["writer"] != writer]
    rule = evidence["release_inference"]
    # Every training label is individually necessary for perfect consistency.
    for i, (pc, row) in enumerate(training):
        altered = training.copy()
        altered[i] = pc, dict(row, receiver=496 if row["receiver"] == 248 else 248)
        rejects(learn, altered)
    short = drops[rule["blocks"]]["tree"]
    long = drops[rule["numbers"]]["tree"]
    for addr in (rule["numbers"], rule["txs"]):
        missing = dict(drops)
        del missing[addr]
        rejects(by_writer, missing, writer, short, long)
    # Two candidates on the same side are ambiguous even with exact shapes.
    for addr in (rule["numbers"], rule["txs"]):
        shifted = dict(drops)
        shifted[2*writer-addr] = shifted.pop(addr)
        rejects(by_writer, shifted, writer, short, long)
    rejects(by_writer, drops, writer, long, short)
    print("controls rejected 28 individual role changes, missing members, same-side ties and wrong trees")


def patch(code, sites, dests):
    trial = bytearray(code)
    for off, dest in zip(sites, dests, strict=True):
        assert trial[off-1] == 0xe8 and trial[off:off+4] == bytes(4)
        struct.pack_into("<i", trial, off, dest-4-(GROUP+off))
    return bytes(trial)


def candidates(evidence, shape):
    # Nine placements have already been derived in point-placement. Consume
    # only its compiler prediction, never its observed order or target record.
    before = bytes.fromhex((POINT/"placed.hex").read_text())[3505:3505+SIZE]
    unlinked = bytes.fromhex(shape["body"])
    test = bytearray(before)
    for off, _, _ in shape["fields"]:
        test[off:off+4] = bytes(4)
    assert test == unlinked
    assert all(before[i:i+4] == bytes(4) for i in FIELDS)
    rule = evidence["release_inference"]
    for off in (267, 308):
        assert GROUP+off+4+word(before, off) == rule["blocks"]
    drops = (rule["numbers"], rule["txs"])
    assert all([i, 4, -4] in shape["fields"] for i in FIELDS)
    inferred = patch(before, FIELDS[2:], drops)
    all_cases = {}
    for route, release in product(permutations(evidence["unordered"]), permutations(drops)):
        code = patch(before, FIELDS, route+release)
        all_cases[route+release] = code
    assert len(set(all_cases.values())) == 4
    return before, inferred, all_cases


def postcompare(image, evidence, group, before, inferred, variants):
    # First access to the unhidden group. All hypotheses are now fixed.
    from io import BytesIO
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    start = GROUP - text["sh_addr"] + text["sh_offset"]
    target = image[start:start+SIZE]
    def valid(buf):
        return len(buf) == SIZE and all(x == y for i, (x, y) in enumerate(zip(buf, target)) if i not in MASK)
    assert valid(inferred)
    raw = bytes.fromhex(group["body"])
    equal = [sum(x == y for x, y in zip(buf, target, strict=True)) for buf in (raw, before, inferred)]
    assert equal == [280, 310, 318]
    print("postcomparison raw, prior, inferred equal", equal, "of", SIZE)
    print("unplaced", [hex(i) for i in FIELDS[:2]], "outside-mask equal", SIZE-len(MASK))
    result = []
    for roles, code in variants.items():
        hit = code == target
        rule = valid(code)
        print("postcomparison", " ".join(map(hex, roles)), "allowed by release test", rule, "full equality", hit)
        result.append(dict(ordered_destinations=roles, sha256=sha(code), allowed=rule, full_equal=hit))
    assert sum(x["full_equal"] for x in result) == 1 and sum(x["allowed"] for x in result) == 2
    for i in range(SIZE):
        test = bytearray(inferred)
        test[i] ^= 1
        assert valid(test) == (i in MASK)
    assert not valid(inferred[1:]) and not valid(inferred[:-1]) and not valid(inferred[1:]+b"\0")
    for off in FIELDS[2:]:
        for d in (-1, 1):
            shifted = bytearray(inferred)
            struct.pack_into("<i", shifted, off, word(shifted, off)+d)
            assert not valid(shifted)
    print("controls flipped all 326 bytes, shifted both release operands and rejected shifted or truncated code")
    return dict(start=GROUP, size=SIZE, raw_sha256=sha(raw), prior_sha256=sha(before),
                inferred_sha256=sha(inferred), target_sha256=sha(target), equal=equal,
                mask_offsets=FIELDS[:2], permutations=result)


def replay():
    image = ELF.read_bytes()
    assert sha(image) == TARGET
    print("node 115", TARGET)
    print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
    builds = [json.loads((HERE / name).read_text()) for name in ("builds.json", "repeat.json", "proof.json")]
    for i, build in enumerate(builds):
        print("compiler run", i+1, "definition counts, router order, release order")
        validate(build)
    assert builds[0]["shapes"] == builds[1]["shapes"] == builds[2]["shapes"]
    a, b = [x["builds"]["typed"]["linked_roots"] for x in builds[:2]]
    assert (a["TXS"][0] < a["NUMBERS"][0]) != (b["TXS"][0] < b["NUMBERS"][0])
    assert (a["TXS"][1] < a["NUMBERS"][1]) == (b["TXS"][1] < b["NUMBERS"][1])
    opened, release, group = compiler_shapes(builds[0])
    answers = []
    for fill in (0, 0xcc):
        node = Hidden(blocked(image, fill))
        rejects(node.read, GROUP, SIZE)
        rejects(node.read, GROUP-1, 2)
        rejects(node.read, GROUP+SIZE-1, 2)
        answers.append(predict(node, opened, release))
    x, y = answers
    assert x == y
    print("withheld all 326 bytes twice, 135313 indexed entries,", len(x["routers"]), "routers,",
          len(x["releases"]), "releases")
    orders = [matches(b, x) for b in builds]
    for i, trials in enumerate(orders):
        passed = [k for k, v in trials.items() if v["shape"] and v["archive"] and v["evm"]]
        assert not passed and not any(v["release"] for v in trials.values())
        print("isolated builds, archive and EVM", trials["isolated"]["archive"], trials["isolated"]["evm"])
        print("compiler run", i+1, "archive + independent EVM translations", passed,
              "release translations", [k for k, v in trials.items() if v["release"]])
    r = x["release_inference"]
    assert r["train"] == 28 and r["folds"] == 8
    positive = [pc for pc, row in x["releases"].items() if row.get("receiver") == 248]
    assert len(positive) == 5
    for pc in positive:
        row = x["releases"][pc]
        print("archive parent, second, writer", hex(row["parent"]), hex(pc), hex(row["writer"]))
    print("other writers", r["folds"], "held out in turn,", r["train"],
          "correct including", len(positive), "second releases")
    print("unseen writer", hex(x["writer"]), "blocks", hex(r["blocks"]),
          "inferred +0x118", hex(r["numbers"]), "+0x127", hex(r["txs"]))
    independent_widths(node, x)
    controls(x)
    # A changed disjoint call must invalidate the evidence, even with a
    # matching second (unwind) path still present.
    witness = x["releases"][positive[0]]["parent"]
    bad = bytearray(blocked(image, 0))
    target_off = next(witness+d for left, right, d in node.segs if left <= witness < right)
    bad[target_off+0x65] ^= 1
    rejects(predict, Hidden(bytes(bad)), opened, release)
    # Require the genuine typed group RELA symbols as well as the body bytes.
    broken = deepcopy(builds[0])
    idx = broken["builds"]["typed"]["ir"]["thin-lto-after-pm"]["ranks"]["GROUP"][0]
    refs = broken["builds"]["typed"]["sections"][idx][2]
    refs[0], refs[1] = refs[1], refs[0]
    rejects(validate, broken, True)
    print("controls rejected corrupted disjoint call and swapped compiler symbols")
    before, inferred, variants = candidates(x, group)
    result = postcompare(image, x, group, before, inferred, variants)
    typed = builds[0]["builds"]["typed"]
    remaining = dict(start=GROUP, end=GROUP+SIZE, relocations=[
        dict(offset=i, symbol=sym_at(builds[0], typed, "GROUP", 0, i), type=4, addend=-4)
        for i in FIELDS[:2]])
    return dict(disjoint=x, translation_checks=orders, comparison=result), inferred, remaining


if __name__ == "__main__":
    record, infer, remaining = replay()
    outputs = {"records.json": json.dumps(record, indent=2)+"\n", "inferred.hex": infer.hex()+"\n",
               "remaining.json": json.dumps(remaining, indent=2)+"\n"}
    assert sys.argv[1:] in ([], ["--record"])
    for name, contents in outputs.items():
        if sys.argv[1:]:
            (HERE / name).write_text(contents)
        else:
            assert (HERE / name).read_text() == contents
    print("PASS retrospective release inference +8 equal bytes, two opener operands unresolved")
