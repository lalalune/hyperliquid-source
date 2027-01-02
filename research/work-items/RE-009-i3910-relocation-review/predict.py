#!/usr/bin/env python3
"""Revisit the three empirical placements with all three code ranges hidden at once."""
import argparse
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path("research/work-items")
CT = ROOT / "RE-009-i3910-constructor-proof"
DB = ROOT / "RE-009-i3910-db-markers"
sys.path[:0] = [str(DB.resolve()), str(CT.resolve())]
from bindings import reader
from image import Image, READER, WINDOWS, apply, datum
from layout import ERASED, check, infer
from evidence import file_index, prepare, support, unwind_translation
from survey import GROUP, SIZE, ELF, TARGET, predict, independent_widths

ARC = 0x1696780
SKIP = {READER: 297, ARC: 231, GROUP: SIZE}
if not __debug__:
    raise RuntimeError("Run without -O for inherited assertion checks")


def one(values):
    value, = values
    return value


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return sha256(data).hexdigest()


def unique_table(ro, base, arms):
    # The five signed words use a common base. Filter by the first byte
    # before evaluating all five equations. No target instruction is read.
    answers = []
    for residue in range(0, 256, 4):
        first = (READER + arms[0] - base - residue) & 255
        for i, byte in enumerate(ro[residue::256]):
            if byte != first:
                continue
            offset = residue + i * 256
            pc = base + offset
            if offset + 20 <= len(ro) and all(
                    pc + word == READER + arm for word, arm in zip(
                        struct.unpack_from("<5i", ro, offset), arms, strict=True)):
                answers.append(pc)
    return one(answers)


class Redacted(Image):
    def __init__(self, stream, fill):
        # The digest-checking reader already withholds nine db-markers
        # subjects. Add the other two subjects before any witness queries.
        super().__init__(stream)
        base, original = self.parts[".text"]
        buf = bytearray(original)
        self.mask = {pc: row[1] for pc, row in WINDOWS.items()} | SKIP
        for pc, size in self.mask.items():
            buf[pc-base:pc-base+size] = bytes([fill]) * size
        self.parts[".text"] = base, bytes(buf)

    def read(self, address, length, section=".rodata"):
        require(all(address + length <= pc or pc + size <= address for pc, size in self.mask.items()),
                "subject read")
        return super().read(address, length, section)


def argument_cell(n, probes):
    # cached_arguments reads String pointer and length, not a BuildMode tag.
    getter = 0x1560A40
    state, data, length, cell, again, table, location, call, data2, length2 = (
        n.ref(getter, i) for i in (0, 10, 17, 29, 51, 58, 65, 82, 92, 99))
    require((data, length, state) == (cell + 8, cell + 16, cell + 24), "LazyLock<String> layout")
    require((data, length, state) == (data2, length2, again), "fast and slow paths")
    checkpoint = tuple(n.ref(0x1692FF0, i) for i in (0x1A3, 0x1B9, 0x1C0, 0x1C7, 0x1D8))
    require(checkpoint == (cell, state, table, location, call), "checkpoint sibling")
    require(state == n.ref(0x1692FF0, 0x6C), "checkpoint ready state")
    require(n.read(cell, 32, ".data") == datum(probes["hub"], 0x187), "cell initializer shape")
    require(n.ptr(cell) == 0x1568DE0 and call == n.got(0x5C87D50), "argument initializer and Once")
    require(n.read(table, 40, ".data.rel.ro") == datum(probes["hub"], 0x2AC), "Once table")
    require([n.ptr(table + i) for i in (24, 32)] == [0x1568980, 0x155FD80], "Once callbacks")
    require(n.read(location, 24, ".data.rel.ro") == datum(probes["hub"], 0x2B3)
            and n.read(n.ptr(location), 76).endswith(b"/library/std/src/sync/once.rs"), "Once location")
    return dict(bases={off: cell for off in (14, 98, 117)}, roles={"ARGUMENTS": cell, "state": state,
                "pointer": data, "length": length, "initializer": n.ptr(cell), "Once": call,
                "vtable": table, "location": location}, edges=dict(n.edges))


def adapter_choice(compatible, refs, alternative):
    # All unrelated references must be visible under the bounded scan.
    # Adding an independent caller must invalidate the unseen-copy rule.
    unseen = [pc for pc in compatible if not refs[hex(pc)] and pc != alternative]
    return one(unseen)


def display(n, probes):
    current = json.loads((HERE/"display.json").read_bytes())[hex(READER)]
    historical = json.loads((HERE/"db-cgu.json").read_bytes())[hex(READER)]
    typed = probes["reader"]
    require(current["body"] == historical["body"] == typed["body"], "Display code shape")
    require([r[:3] for r in current["fields"]] == [r[:3] for r in typed["fields"]], "RELA shape")
    ro_base, ro = n.parts[".rodata"]
    jump = unique_table(ro, ro_base, current["arms"])
    audit = {}
    values = reader(n, probes, audit, jump)
    bases = {f[0]: base for f, base in zip(current["fields"], values, strict=True)}
    require(apply(typed, READER, values) == apply(current, READER, values), "same placed code")
    # Actual tag order and every full literal including the terminator must
    # come from the corrected object, independently of its code comparison.
    for off, raw in current["literals"].items():
        literal = bytes.fromhex(raw)
        require(literal == datum(typed, int(off)) and bases[int(off)] == one(n.literals(literal)),
                "typed/live literal")
    wrong = [int(k) for k, v in historical["literals"].items() if v != current["literals"][k]]
    require(sorted(wrong) == [115, 277], "older message/control")
    require(current["arms"] == historical["arms"], "earlier dispatch layout")
    by_off = {off: sym for off, kind, add, sym in current["fields"]}
    typed_names = {off: sym for off, kind, add, sym in typed["fields"]}
    require(by_off[42] == by_off[258] and by_off[96] == by_off[204], "current alias model")
    require(typed_names[96] != typed_names[204] and bases[96] != bases[204], "distinct typed callbacks")
    # Incoming-reference absence is a heuristic. Demonstrate exactly how
    # the choice depends on that premise and retain both String permutations.
    refs = audit["outside_refs"]
    summary = {}
    for key, off in (("join", 150), ("u64", 42), ("string_display", 204)):
        compatible = [int(v, 16) for v in audit[key]]
        winner = adapter_choice(compatible, refs, None)
        require(winner == bases[off], "unreferenced callback")
        try:
            adapter_choice(compatible, refs, winner)
        except ValueError:
            pass
        else:
            raise ValueError("extra visible user retained selection")
        summary[key] = {hex(pc): refs[hex(pc)] for pc in compatible}
    string, rocks = bases[96], bases[204]
    require(n.text(string)[:19] == n.text(rocks)[:19] and n.ref(string, 17) == n.ref(rocks, 17),
            "String alias tail targets")
    return dict(bases=bases, candidates=summary, live_alias=[96, 204], superseded_literals=sorted(wrong),
                compiler_sha256=current["compiler_sha256"], typed_sha256=sha(bytes.fromhex(typed["body"])),
                arms=current["arms"], disjoint_string=[n.ref(0x1692BF0, 0x13), n.ref(0x44681E0, 0x48)])


def constructor(raw, fill):
    doc = json.loads((CT/"links.json").read_bytes())
    shapes = check(doc)
    rows = {k: doc["builds"][k] for k in ERASED}
    opened, released, group = shapes
    elf = ELFFile(BytesIO(raw))
    shadow = bytearray(raw)
    for pc, size in SKIP.items():
        offset = file_index(elf, pc, size)
        shadow[offset:offset + size] = bytes([fill]) * size
    n, _ = prepare(bytes(shadow), group, fill)
    n.spans.update(SKIP)
    del raw, shadow, elf
    ev = predict(n, opened, released)
    independent_widths(n, ev)
    pair = infer(rows, ev["labelled"], ev["unordered"])
    fixed, slots = support(n, ev)
    release = ev["release_inference"]
    bases = fixed | {280: release["numbers"], 295: release["txs"], 39: pair[0], 60: pair[1]}
    require(len(fixed) == 9 and len(bases) == 13, "constructor field partition")
    # The disjoint geometry is invariant under simultaneous relabelling.
    # Only the typed compiler model distinguishes the anonymous openers.
    swapped = deepcopy(rows)
    for row in swapped.values():
        roots = row["roots"]
        roots["TXS"], roots["NUMBERS"] = roots["NUMBERS"], roots["TXS"]
    other = infer(swapped, ev["labelled"], ev["unordered"])
    require(other == tuple(reversed(pair)), "simultaneous relabelling")
    for family, labels in ((rows, pair), (swapped, other)):
        for row in family.values():
            unwind_translation(row["roots"], ev, labels)
    changed = deepcopy(doc)
    changed["builds"].update(swapped)
    try:
        check(changed)
    except (AssertionError, ValueError, KeyError):
        pass
    else:
        raise ValueError("ET_REL roots allowed relabelling")
    return dict(bases=bases, labelled=ev["labelled"], unordered=ev["unordered"],
                relabelled=other, release=release, compiler_sha256=sha(bytes.fromhex(group["body"])),
                slots=slots, typed_projections=list(rows), fields=group["fields"])


def run():
    with ELF.open("rb") as f:
        require(sha(f.read()) == TARGET, "#115 digest")
    answers = []
    for fill in (0, 0xCC):
        probes = json.loads((DB/"objects.json").read_bytes())
        with ELF.open("rb") as f:
            view = Redacted(f, fill)
        for pc, size in SKIP.items():
            for addr, length in ((pc, size), (pc - 1, 2), (pc + size - 1, 2)):
                try:
                    view.read(addr, length, ".text")
                except ValueError as exc:
                    require(str(exc) == "subject read", "unexpected control failure")
                else:
                    raise ValueError("unredacted subject")
        arc = argument_cell(view, probes)
        disp = display(view, probes)
        del view
        rpc = constructor(ELF.read_bytes(), fill)
        answers.append({hex(ARC): arc, hex(READER): disp, hex(GROUP): rpc})
        print(f"fill {fill:02x}", "ARGUMENTS 3 fields, Display 16 fields, RPC group 13 fields")
    require(answers[0] == answers[1], "prediction depended on hidden bytes")
    return dict(node115_sha256=TARGET, withheld={hex(k): n for k, n in SKIP.items()}, predictions=answers[0])


if __name__ == "__main__":
    args = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    args.add_argument("--record", action="store_true")
    opts = args.parse_args()
    print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
    output = json.dumps(run(), indent=2) + "\n"
    path = HERE / "predictions.json"
    if opts.record:
        path.write_text(output)
    require(path.read_text() == output, "prediction report")
    print("PASS both fills, alias controls, conditional predictions", sha(output.encode()))
