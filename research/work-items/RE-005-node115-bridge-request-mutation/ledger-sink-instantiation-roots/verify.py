#!/usr/bin/env python3
"""RE-005 #3917: which node #115 threads reach each instantiation of the finalized-withdrawal ledger event.

Static only; the pinned ELF is read as bytes and never executed. One reference census over all of .text
collects every statically resolvable edge into a function: E8/E9 rel32 calls and jumps, FF15/FF25 calls and
jumps through RELATIVE slots, 48/4C 8B loads of RELATIVE slots, 48/4C 8D RIP-relative leas, and RELATIVE
data relocations. Owners come from .eh_frame FDE starts. From the three instantiations of the action body
(0x54f2840 recording, 0x54f2b10 and 0x2c02dd0 discarding) the script walks every edge upwards to a fixed
point and requires: the three ancestor sets are pairwise disjoint, and each has exactly one root, a
function referenced only from data. Each root is tied to its creator: the FnOnce vtable or tokio task
vtable that holds it, the single lea of that vtable, and at the lea site the boxed closure size, the
thread name and the spawn helper slot. Byte patches of single edges must change the derived record.

Without --write the derived record must equal records.json.

    python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-sink-instantiation-roots/verify.py [--write]
"""

import argparse
import bisect
import json
import pathlib
import struct
import sys
from collections import defaultdict

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import SHA256, EvidenceError, Image, load_image  # noqa: E402

RECORDS = HERE / "records.json"
SEEDS = {"recording": 0x54F2840, "discard_twin": 0x54F2B10, "discard": 0x2C02DD0}
SPAWN_SLOT, SPAWN_HELPER = 0x64E1750, 0x15D63C0
ALLOC_SLOT, MEMCPY_SLOT = 0x64DF480, 0x64DF508
# Closure creators: (family, vtable, lea site, name string, name length, boxed size).
THREADS = (
    ("recording", 0x64471A0, 0x2AEE351, 0x605BC9, 0x19, 0x718),
    ("recording", 0x64471A0, 0x2CB9881, 0x60F021, 0x19, 0x718),
    ("discard_twin", 0x64B8A00, 0x5A6CE58, 0x93AFE8, 0x1B, 0xB8),
)
TASK_VTABLE, TASK_LEA = 0x6449FB0, 0x2B3AC57
# Labels near each root: (lea site, string, length, whether the length is stored as an imm32 right after).
# 0x605fe1 has no such store; its 0x3d bytes end where the next string, 0x60601e, starts.
LABELS = (
    (0x5A6E9B8, 0x93B117, 0x19, True), (0x5A34E74, 0x93B00F, 0x22, True), (0x5A34F65, 0x93B031, 0x25, True),
    (0x2B42331, 0x605FE1, 0x3D, False), (0x2B425BD, 0x60601E, 0x1B, True),
)
# Operand offsets read from Exchange-like `self` by the two layouts (0x2c02dd0 vs 0x54f2840).
LAYOUT = (
    ("bridge2 state (RSI of the state step)", 0x2C02E03, 0xBA0, 0x54F2873, 0x1710),
    ("history (R8 of the state step)", 0x2C02E0A, 0x3F08, 0x54F287A, 0x4A78),
    ("clearinghouse vector length", 0x2C02E70, 0x7D0, 0x54F28E6, 0x1340),
    ("clearinghouse vector pointer", 0x2C02E97, 0x7C8, 0x54F290E, 0x1338),
    ("ledger sink receiver (RDI)", 0x2C02F25, 0xB9B, 0x54F29A3, 0x7C0),
    ("time, low 8 bytes", 0x2C02E1C, 0x60, 0x54F2889, 0x60),
)
CONTROLS = (
    ("recording_call_to_twin", "e8", 0x551C978, 0x54F2B10),
    ("discard_call_to_recording", "e8", 0x2BDBD73, 0x54F2840),
    ("root_slot_call_moved", "ff15", 0x2A929BA, 0x64E71D8),
    ("slow_vtable_lea_moved", "lea", 0x5A6CE58, 0x64B8A08),
)


class Failure(Exception):
    pass


class Census:
    def __init__(self, image):
        self.image = image
        self.rel = image.relative()
        self.base, text = image.text_bytes()
        self.text = bytearray(text)
        self.refs = defaultdict(set)
        self.data = defaultdict(set)
        for slot, target in self.rel.items():
            self.data[target].add(slot)
        self.scan(0, len(self.text))

    def scan(self, low, high):
        text, base, rel, refs = self.text, self.base, self.rel, self.refs
        for i in range(max(low, 0), min(high, len(text) - 7)):
            op = text[i]
            if op == 0xE8 or op == 0xE9:
                dest = base + i + 5 + struct.unpack_from("<i", text, i + 1)[0]
                refs[dest].add(("call" if op == 0xE8 else "jmp", base + i))
            elif op == 0xFF and text[i + 1] in (0x15, 0x25):
                slot = base + i + 6 + struct.unpack_from("<i", text, i + 2)[0]
                if slot in rel:
                    refs[rel[slot]].add(("slot%#x" % slot, base + i))
            elif (op == 0x48 or op == 0x4C) and text[i + 1] in (0x8B, 0x8D) and text[i + 2] & 0xC7 == 0x05:
                dest = base + i + 7 + struct.unpack_from("<i", text, i + 3)[0]
                if text[i + 1] == 0x8D:
                    refs[dest].add(("lea", base + i))
                elif dest in rel:
                    refs[rel[dest]].add(("load%#x" % dest, base + i))

    def patch(self, va, data):
        """Rewrite bytes at va and rescan every edge whose encoding could overlap them."""
        at = va - self.base
        low, high = at - 8, at + len(data) + 8
        for target in list(self.refs):
            self.refs[target] = {ref for ref in self.refs[target] if not low <= ref[1] - self.base < high}
        self.text[at:at + len(data)] = data
        self.scan(low, high)

    def owner(self, va):
        try:
            return self.image.fde(va)[0]
        except EvidenceError:
            return None


def ancestry(census, seed):
    """Every function with a static edge into the seed's caller closure; roots are referenced only from data."""
    seen, order, roots = {seed: None}, [seed], []
    index = 0
    while index < len(order):
        function = order[index]
        index += 1
        edges = sorted(census.refs.get(function, ()), key=lambda ref: ref[1])
        if not edges:
            roots.append(dict(function="%#x" % function, data=["%#x" % s for s in sorted(census.data.get(function, ()))]))
        for kind, site in edges:
            parent = census.owner(site)
            if parent is None:
                raise Failure("edge %s at %#x has no FDE owner" % (kind, site))
            if parent not in seen:
                seen[parent] = (kind, site, function)
                order.append(parent)
    links = ["%#x <- %s@%#x in %#x" % (child, kind, site, parent)
             for parent, link in seen.items() if link for kind, site, child in [link]]
    return set(seen), roots, sorted(links, key=lambda text: int(text.split()[-1], 16))


def read(image, va, count):
    return bytes(image.blob[image.offset(va):image.offset(va) + count])


def qword(image, va):
    return struct.unpack_from("<Q", image.blob, image.offset(va))[0]


def window(image, start, end):
    """Byte-level decode of the few instruction shapes the creator checks rely on."""
    out = {}
    data = read(image, start, end - start)
    for i in range(len(data) - 7):
        va = start + i
        if data[i] == 0xBF:                                             # mov edi, imm32
            out.setdefault("edi", []).append((va, struct.unpack_from("<I", data, i + 1)[0]))
        if data[i] == 0xBA:                                             # mov edx, imm32
            out.setdefault("edx", []).append((va, struct.unpack_from("<I", data, i + 1)[0]))
        if data[i] == 0xBE:                                             # mov esi, imm32
            out.setdefault("esi", []).append((va, struct.unpack_from("<I", data, i + 1)[0]))
        if data[i] == 0xFF and data[i + 1] == 0x15:
            out.setdefault("slot", []).append((va, va + 6 + struct.unpack_from("<i", data, i + 2)[0]))
        if data[i] == 0x48 and data[i + 1] == 0x8D and data[i + 2] & 0xC7 == 0x05:
            out.setdefault("lea", []).append((va, (data[i + 2] >> 3) & 7, va + 7 + struct.unpack_from("<i", data, i + 3)[0]))
        if data[i] == 0x4C and data[i + 1] == 0x8D and data[i + 2] & 0xC7 == 0x05:
            out.setdefault("lea", []).append((va, 8 + ((data[i + 2] >> 3) & 7), va + 7 + struct.unpack_from("<i", data, i + 3)[0]))
    return out


def check_threads(image, census):
    rel = census.rel
    facts = []
    for family, vtable, lea, name, length, size in THREADS:
        drop, vsize, align, call_once = rel.get(vtable), qword(image, vtable + 8), qword(image, vtable + 16), rel.get(vtable + 24)
        if (vsize, align) != (size, 8) or drop is None or call_once is None:
            raise Failure("vtable %#x" % vtable)
        users = sorted(site for kind, site in census.refs.get(vtable, ()) if kind == "lea")
        if lea not in users:
            raise Failure("vtable %#x not built at %#x" % (vtable, lea))
        span = window(image, lea - 0x40, lea + 0x18)
        allocs = [va for va, slot in span.get("slot", []) if slot == ALLOC_SLOT]
        copies = [va for va, slot in span.get("slot", []) if slot == MEMCPY_SLOT]
        spawns = [va for va, slot in span.get("slot", []) if slot == SPAWN_SLOT and va > lea]
        name_leas = [target for va, reg, target in span.get("lea", []) if reg == 7 and va < lea]       # rdi
        sizes = {value for _, value in span.get("edi", []) + span.get("edx", [])}
        lengths = {value for va, value in span.get("esi", []) if va > lea}
        if not (allocs and copies and spawns and name_leas[-1:] == [name] and size in sizes and length in lengths):
            raise Failure("spawn window at %#x: %s" % (lea, span))
        text = read(image, name, length).decode()
        facts.append(dict(family=family, vtable="%#x" % vtable, drop="%#x" % drop, size="%#x" % vsize,
                          call_once="%#x" % call_once, vtable_leas=["%#x" % site for site in users],
                          creator="%#x" % census.owner(lea), lea="%#x" % lea, thread_name=text,
                          spawn_call="%#x" % spawns[0], spawn_slot="%#x" % SPAWN_SLOT))
    if rel.get(SPAWN_SLOT) != SPAWN_HELPER:
        raise Failure("spawn slot")
    users = sorted(site for kind, site in census.refs.get(TASK_VTABLE, ()) if kind == "lea")
    words = 0
    while TASK_VTABLE + 8 * words in rel:
        words += 1
    task = dict(vtable="%#x" % TASK_VTABLE, poll="%#x" % rel.get(TASK_VTABLE), vtable_leas=["%#x" % s for s in users],
                function_words=words, next_word="%#x" % qword(image, TASK_VTABLE + 8 * words),
                creator="%#x" % census.owner(TASK_LEA),
                creator_callers=sorted("%s@%#x in %#x" % (kind, site, census.owner(site))
                                       for kind, site in census.refs.get(census.owner(TASK_LEA), ())))
    labels = []
    for site, string, length, stored in LABELS:
        lea_target = site + 7 + struct.unpack_from("<i", read(image, site, 7), 3)[0]
        if lea_target != string:
            raise Failure("label lea at %#x points to %#x" % (site, lea_target))
        if stored and struct.pack("<I", length) not in read(image, site + 7, 0x18):
            raise Failure("label length %#x not stored after %#x" % (length, site))
        labels.append(dict(site="%#x" % site, function="%#x" % census.owner(site),
                           text=read(image, string, length).decode(), length="%#x" % length))
    return facts, task, labels


def check_layout(image):
    rows = []
    for name, va_a, off_a, va_b, off_b in LAYOUT:
        for va, off in ((va_a, off_a), (va_b, off_b)):
            raw = read(image, va, 12)
            if not (off.to_bytes(4, "little") in raw or (off < 0x80 and bytes([off]) in raw)):
                raise Failure("offset %#x not encoded at %#x" % (off, va))
        rows.append(dict(field=name, discard=("%#x" % off_a, "%#x" % va_a), recording=("%#x" % off_b, "%#x" % va_b),
                         shift="%#x" % (off_b - off_a)))
    return rows


def data_entries(census, members):
    """Members that RELATIVE data also references, with how many code edges read each slot.

    A slot read by no FF15/FF25 call or 8B load could be dispatched dynamically, so such a member would be a
    further entry; only the root may have one."""
    users = defaultdict(int)
    for edges in census.refs.values():
        for kind, _ in edges:
            if kind.startswith("slot") or kind.startswith("load"):
                users[int(kind[4:], 16)] += 1
    return sorted(("%#x" % function, "%#x" % slot, users[slot])
                  for function in members for slot in census.data.get(function, ()))


def derive(image, census):
    families = {}
    for name, seed in SEEDS.items():
        members, roots, links = ancestry(census, seed)
        entries = data_entries(census, members)
        extra = [row for row in entries if row[2] == 0 and row[0] not in [root["function"] for root in roots]]
        if extra:
            raise Failure("%s members reachable from unread data: %s" % (name, extra))
        families[name] = dict(seed="%#x" % seed, ancestors=len(members), roots=roots, links=links, members=members,
                              data_entries=entries)
    overlaps = {}
    names = list(SEEDS)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            overlaps["%s/%s" % (a, b)] = sorted("%#x" % f for f in families[a]["members"] & families[b]["members"])
    for family in families.values():
        del family["members"]
    return families, overlaps


def assemble(image, census):
    families, overlaps = derive(image, census)
    threads, task, labels = check_threads(image, census)
    return dict(target=SHA256, families=families, overlaps=overlaps, threads=threads, task=task, labels=labels,
                layout=check_layout(image))


def summarize(record):
    return json.dumps(dict(families={k: (v["ancestors"], v["roots"]) for k, v in record["families"].items()},
                           overlaps=record["overlaps"]), sort_keys=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    census = Census(image)
    record = assemble(image, census)
    for name, family in record["families"].items():
        if len(family["roots"]) != 1 or not family["roots"][0]["data"]:
            raise Failure("%s has roots %s" % (name, family["roots"]))
    if any(record["overlaps"].values()):
        raise Failure("ancestor sets overlap: %s" % record["overlaps"])
    expected_roots = {"recording": "0x2a92960", "discard_twin": "0x5a34440", "discard": "0x2b1df60"}
    if {k: v["roots"][0]["function"] for k, v in record["families"].items()} != expected_roots:
        raise Failure("roots changed")
    if [t["call_once"] for t in record["threads"]] != ["0x2a92960", "0x2a92960", "0x5a34440"]:
        raise Failure("thread closures do not hold the roots")
    if (record["task"]["poll"], record["task"]["vtable_leas"], record["task"]["function_words"]) != (
            "0x2b1df60", ["%#x" % TASK_LEA], 7):
        raise Failure("task vtable")
    baseline = summarize(record)
    controls = []
    for name, kind, va, target in CONTROLS:
        mutated = census
        original = bytes(mutated.text[va - mutated.base:va - mutated.base + 7])
        if kind == "e8":
            data = b"\xe8" + struct.pack("<i", target - (va + 5))
        elif kind == "ff15":
            data = b"\xff\x15" + struct.pack("<i", target - (va + 6))
        else:
            data = original[:3] + struct.pack("<i", target - (va + 7))
        if kind in ("e8", "ff15") and original[:len(data) - 4] != data[:len(data) - 4]:
            raise Failure("control %s site is not %s" % (name, kind))
        mutated.patch(va, data)
        try:
            try:
                changed = summarize(dict(zip(("families", "overlaps"), derive(image, mutated)))) != baseline
            except Failure:
                changed = True
            if not changed and kind == "lea":
                try:
                    check_threads(image, mutated)
                except Failure:
                    changed = True
        finally:
            mutated.patch(va, original[:len(data)])
        if not changed:
            raise Failure("control %s left the record unchanged" % name)
        controls.append(dict(name=name, site="%#x" % va, kind=kind, new_target="%#x" % target))
        print("control %-28s %#x -> %#x: detected" % (name, va, target))
    if summarize(dict(zip(("families", "overlaps"), derive(image, census)))) != baseline:
        raise Failure("census not restored after controls")
    record["controls"] = controls
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if args.write:
        RECORDS.write_text(text)
    elif RECORDS.read_text() != text:
        raise Failure("records.json differs from the derived record")
    print("target %s" % SHA256)
    for name, family in record["families"].items():
        print("%-13s seed %s: %d ancestors, root %s (data %s)" % (
            name, family["seed"], family["ancestors"], family["roots"][0]["function"], family["roots"][0]["data"]))
    for thread in record["threads"]:
        print("thread %r: vtable %s size %s call_once %s, built at %s in %s, spawned at %s" % (
            thread["thread_name"], thread["vtable"], thread["size"], thread["call_once"], thread["lea"],
            thread["creator"], thread["spawn_call"]))
    print("task vtable %s poll %s built at %s in %s; callers %s" % (
        record["task"]["vtable"], record["task"]["poll"], record["task"]["vtable_leas"][0], record["task"]["creator"],
        record["task"]["creator_callers"]))
    print("ancestor sets pairwise disjoint; controls detected %d/%d" % (len(controls), len(CONTROLS)))
    print("records.json %s" % ("written" if args.write else "matches"))
    print("PASS")


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
