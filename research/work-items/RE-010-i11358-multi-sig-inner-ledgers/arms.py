#!/usr/bin/env python3
"""Compare the handlers behind the switch for inner actions with the handlers of ordinary actions.

    arms.py            print the table (arms.tsv)
    arms.py --check    derive it again, compare it with arms.tsv and run two controls

A handler of an ordinary action (switch at 0x54a3a00, or 0x2bda7c0 in the other
copy of the engine) first runs the restriction check and two shared gates, then
does the work. The handler that the inner switch calls (0x55f99b0, or 0x2bdbaa0)
has no gates; the multiSig arm runs them once for the inner action. For each of
the 92 arms this compares what follows the second gate:

  callee   the ordinary handler calls the inner handler itself
  inlined  both make the same calls and store the same status words; the
           ordinary one also calls the drop loop of its asset set and its
           landing pad, and may hold the 0x120 refusal of the restriction check
  none     arm 0 (`noop`): no call on either side
  differs  anything else

Calls of panics, the allocator and the unwinder are left out. This compares
calls and status words, not every instruction. Static: nothing is executed.
Needs capstone.
"""
import collections
import pathlib
import re
import struct
import sys

import capstone

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115  # noqa: E402

# name: inner table, ordinary table, second gate, drop loop, landing pad
SWITCHES = {
    "replay": (0x927B08, 0x92688C, 0x5551540, 0x51E4C80, 0x524D480),
    "other": (0x60A360, 0x609F00, 0x2C206B0, 0x2443A40, 0x2474630),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def cold(t):
    return isinstance(t, int) and (0x1680B00 <= t < 0x1681F00 or t >= 0x6350000)


class View:
    def __init__(self, image, data):
        self.image, self.data, self.rel, self.ends = image, data, image.relative(), image.fde_ends

    def code(self, start, end):
        o = self.image.offset(start)
        return list(MD.disasm_lite(bytes(self.data[o:o + end - start]), start))

    def target(self, ins):
        address, size, _, ops = ins
        if ops.startswith("0x"):
            return int(ops, 16)
        m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", ops)
        if not m:
            return ops
        slot = address + size + (1 if m[1] == "+" else -1) * int(m[2], 16)
        return self.rel.get(slot, "import:%x" % slot)

    def arm(self, table, index):
        """The block that the jump table enters, up to its first jump."""
        start = table + struct.unpack_from("<i", self.data, self.image.offset(table + 4 * index))[0]
        out = []
        for ins in self.code(start, start + 0x400):
            out.append(ins)
            if ins[2] in ("jmp", "ret"):
                break
        return out

    def calls(self, code):
        return collections.Counter(t for i in code if i[2] == "call" and not cold(t := self.target(i)))

    def words(self, code):
        return collections.Counter(m[1] for i in code if i[2] == "mov" and i[3].startswith("word ptr")
                                   and (m := re.search(r", (0x[0-9a-f]+)$", i[3])))


def compare(view, name, index):
    inner_table, table, gate, drop, pad = SWITCHES[name]
    block, inner_block = view.arm(table, index), view.arm(inner_table, index)
    handler = next(t for i in block if i[2] == "call" and not cold(t := view.target(i)))
    code = view.code(handler, view.ends[handler])
    gates = [k for k, i in enumerate(code) if i[2] == "call" and view.target(i) == gate]
    if len(gates) != 1:
        raise SystemExit("arm %d: %d second gates" % (index, len(gates)))
    body = code[gates[0] + 1:]
    inner = [t for i in inner_block if i[2] == "call" and not cold(t := view.target(i))]
    calls, words = view.calls(body), view.words(body)
    words.pop("0x120", None)
    for extra in (drop, pad):
        calls.pop(extra, None)
    if not inner:
        result = "none" if not calls else "differs"
    elif inner[0] in calls:
        result = "callee"
    else:
        code = view.code(inner[0], view.ends[inner[0]])
        same = view.calls(code) == calls and view.words(code) == words
        result = "inlined" if same else "differs"
    return handler, inner[0] if inner else 0, result


def table(data=None):
    image = x86_115.load_image()
    view = View(image, data if data is not None else image.blob)
    rows = ["switch\tarm\ttag\tordinary\tinner\tresult"]
    for name in SWITCHES:
        for index in range(92):
            handler, inner, result = compare(view, name, index)
            rows.append("%s\t%d\t%#x\t%#x\t%#x\t%s" % (name, index, 0x86 + index, handler, inner, result))
    return "\n".join(rows) + "\n"


def main():
    if "--check" not in sys.argv:
        sys.stdout.write(table())
        return
    want = (HERE / "arms.tsv").read_text()
    if table() != want:
        sys.exit("arms.tsv differs")
    image = x86_115.load_image()
    # the call of 0x55f3d50 in the inner tokenDelegate handler, then the status word 0x154 there
    for what in ("call", "word"):
        data = bytearray(image.blob)
        start = image.offset(0x532F800)
        if what == "call":
            site = next(i for i in View(image, data).code(0x532F800, image.fde_ends[0x532F800]) if i[2] == "call")[0]
            data[image.offset(site) + 1] ^= 0x10
        else:
            data[data.index(b"\x54\x01", start)] ^= 1
        changed = [(a, b) for a, b in zip(want.splitlines(), table(data).splitlines()) if a != b]
        if len(changed) != 1 or not changed[0][1].endswith("differs") or "\t34\t" not in changed[0][1]:
            sys.exit("control %s: %s" % (what, changed))
    count = collections.Counter(tuple(r.split("\t")[::5]) for r in want.splitlines()[1:])
    print("arms.tsv reproduced; 2 controls each change arm 34 only;", ", ".join("%s %s %d" % (*k, v) for k, v in sorted(count.items())))


if __name__ == "__main__":
    main()
