#!/usr/bin/env python3
"""RE-011 #3918: the L1 action each node #115 CoreWriter action becomes, as #115 itself serializes it.

For every case the CoreWriter parser 0x38bf120 runs in the offline interpreter (tools/x86_115.py, the harness of
RE-011-i3918-corewriter-parser-emulation), and then, in the same memory, the indented-JSON `Action` writer
0x36aef70 runs on the pushed element. The binary is never executed; its instruction bytes are interpreted.

    python3 -B emulate.py            # recompute every case and compare with cases.tsv, run the controls
    python3 -B emulate.py --write    # also write cases.tsv
"""
import argparse
import csv
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    "corewriter_parser", ROOT / "research/work-items/RE-011-i3918-corewriter-parser-emulation/emulate.py")
E = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(E)
X = E.X

PRETTY_ACTION_WRITER = 0x36AEF70     # RE-010-action-serialize-tag-dispatch-115 form B; indented JSON (RE-005 pretty packets)
ACTION_COPY = (0x38C0267, 0xF0)      # `mov edx, 0xf0` before the memcpy of the built Action into the element
SER = E.HEAP_BASE + 0xA000           # serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>
VEC = E.HEAP_BASE + 0xA100           # Vec<u8> {cap, ptr, len}
INDENT = E.HEAP_BASE + 0xA200
VARIANTS = ROOT / "research/work-items/RE-010-action-serialize-tag-dispatch-115/variants.tsv"
ADDR = [bytes(range(0x41 + 20 * i, 0x41 + 20 * i + 20)) for i in range(2)]
USER = b"\x77" * 20                  # topic 1 user address used by the parser harness
_machines = []


class Capture(E.Run):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        _machines.append(self)


E.Run = Capture


def write_pretty(m):
    """Run 0x36aef70(&Action, &mut Serializer); serializer fields from 0x471ba50/0x44b0f90: writer +0,
    indent slice +8/+0x10, current_indent +0x18, has_value +0x20."""
    mem = m.memory
    mem.put_bytes(INDENT, b"  ")
    mem.put_bytes(VEC, E.u64(0) + E.u64(1) + E.u64(0))
    mem.put_bytes(SER, E.u64(VEC) + E.u64(INDENT) + E.u64(2) + E.u64(0) + bytes(8))
    m.step_limit = 5_000_000
    rax = m.run(PRETTY_ACTION_WRITER, {X.RDI: E.VEC, X.RSI: SER})
    n = mem.read(VEC + 16, 8)
    return rax, mem.bytes_at(mem.read(VEC + 8, 8), n) if n else b""


def base_values(action):
    out, a = [], 0
    for kind in E.WORDS[action]:
        if kind == "A":
            out.append(ADDR[a])
            a += 1
        else:
            out.append(1)
    return out


S8 = [0, 1, 10, 99999999, 100000000, 150000000, 123456789012, E.SCALED_MAX]
SWEEP = {
    1: {0: [0, 7, 0xFFFFFFFF], 1: [0], 2: S8, 3: S8, 4: [0], 5: [1, 2, 3], 6: [0, 2, (1 << 128) - 1]},
    2: {1: [0], 2: [0, 5, (1 << 64) - 1]},
    3: {1: [0, (1 << 64) - 1], 2: [0]},
    4: {0: [0, (1 << 64) - 1]},
    5: {0: [0, 12345]},
    6: {1: [0, (1 << 64) - 1], 2: [0, 77]},
    7: {0: [0, (1 << 64) - 1], 1: [0]},
    8: {0: [0, 9], 1: [1, 2, 3], 2: [0, 5]},
    10: {0: [0, 0xFFFFFFFF], 1: [0, 77, E.SCALED_MAX]},
    11: {0: [0, 0xFFFFFFFF], 1: [0, (1 << 128) - 1]},
    12: {0: [0, (1 << 64) - 1]},
    13: {2: [0, 0xFFFFFFFE, 0xFFFFFFFF], 3: [0, 0xFFFFFFFE, 0xFFFFFFFF], 4: [0, 9], 5: [0, 9]},
    15: {0: [0, 1, 2, 3], 1: [0, 9], 2: [0, 9]},
    16: {1: [1, 2, 3]},
}
A17 = [(0, 0, 5, 1), (0, 0, 5, 100000), (0, 0, 5, 123456789), (0, 0, 0xFFFFFFFF, (1 << 64) - 1),
       (1, 0, 5, 0), (1, 0, 5, 7), (1, 0, 5, 1200000), (2, 3, 0, 0), (2, 3, 0, 250000), (2, 0xFFFFFFFF, 0, 10),
       (3, 4, 6, 1), (3, 4, 6, 1 << 63)]
A9 = [b"", b"name", b"x" * 31, "hé \"q\" \\ /".encode(), b"\x01\x1f\x7f", b"y" * 255]


def cases():
    """(name, raw, ctx58)."""
    out = []
    for action in sorted(E.WORDS):
        if action == 17:
            continue
        out.append(("a%d-base" % action, E.frame(action, E.payload_words(action, base_values(action))), 0))
        for i, values in SWEEP[action].items():
            for v in values:
                vals = base_values(action)
                vals[i] = v
                out.append(("a%d-w%d-%x" % (action, i, v), E.frame(action, E.payload_words(action, vals)), 0))
    for kind, first, second, amount in A17:
        out.append(("a17-%d-%x-%x-%x" % (kind, first, second, amount),
                    E.frame(17, E.payload_words(17, [kind, first, second, amount])), 0))
    for text in A9:
        out.append(("a9-len%d-%s" % (len(text), text[:4].hex()), E.frame(9, E.action9(text, address=ADDR[0])), 0))
    for chain in (1, 2, 3):
        for action in (3, 4, 5, 16):
            out.append(("a%d-chain%d" % (action, chain), E.frame(action, E.payload_words(action, base_values(action))),
                        chain))
        out.append(("a9-chain%d" % chain, E.frame(9, E.action9(b"agent", address=ADDR[0])), chain))
        for action in (1, 2, 6, 13, 15):
            out.append(("a%d-chain%d" % (action, chain), E.frame(action, E.payload_words(action, base_values(action))),
                        chain))
    return out


def variant_names():
    with VARIANTS.open() as fh:
        return {int(r["tag_word"], 16): (r["rust_variant"], r["wire_name"]) for r in csv.DictReader(fh, delimiter="\t")
                if r["tag_word"].startswith("0x")}  # VoteGlobal is the dataful variant ("<0x86")


def evaluate(image, raw, ctx58, patches=None):
    _machines.clear()
    r = E.run_case(image, raw, ctx58=ctx58, patches=patches)
    if r["outcome"] != "pushed":
        return dict(outcome=r["outcome"], tag="-", json="-", element=b"")
    try:
        rax, text = write_pretty(_machines[-1])
    except (X.Halt, X.EvidenceError) as exc:   # e.g. a mutated tag word selects a writer for another payload
        return dict(outcome="serialize-halt: %s" % exc, tag="-", json="-", element=r["element"])
    if rax != 0:
        return dict(outcome="serialize-error", tag="-", json="-", element=r["element"])
    doc = json.loads(text.decode("utf-8"))
    compact = json.dumps(doc, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    return dict(outcome="pushed", tag="%#x" % int.from_bytes(r["element"][:8], "little"), json=compact,
                element=r["element"], pretty=text)


HEADER = ("name", "action_id", "ctx58", "raw_hex", "outcome", "tag_word", "rust_variant", "json")
CONTROLS = (
    # (name, address, byte, cases that must change)
    ("vault-tag-b3", 0x38BFAB5, 0xB3, ("a2-base", "a2-w1-0")),            # `mov eax, 0xb2` immediate (action 2 arm)
    ("chain-offset-59", 0x38BF453, 0x59, ("a4-chain3", "a9-chain1")),     # `movzx r14d, byte [r14+0x58]` disp8
    ("bole-op-bound-3", 0x38BF690, 0x03, ("a15-w0-3",)),                      # `cmp ecx, 4` (0x38bf68e) immediate -> 3
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = E.load_image()
    names = variant_names()
    rows, problems = [], []
    for name, raw, ctx58 in cases():
        r = evaluate(image, raw, ctx58)
        action = int.from_bytes(raw[1:4], "big")
        variant = "-"
        if r["outcome"] == "pushed":
            el = r["element"]
            if el[0xF0:0x104] != USER or el[0x104:0x124] != bytes(range(32)):
                problems.append("%s: user/hash not at +0xf0/+0x104" % name)
            rust, wire = names.get(int(r["tag"], 16), ("?", "?"))
            variant = rust
            if json.loads(r["json"])["type"] != wire:
                problems.append("%s: JSON type %s != variants.tsv wire name %s" % (name, r["json"][:40], wire))
        else:
            problems.append("%s: %s" % (name, r["outcome"]))
        rows.append((name, str(action), str(ctx58), raw.hex(), r["outcome"], r["tag"], variant, r["json"]))
    text = "\t".join(HEADER) + "\n" + "".join("\t".join(row) + "\n" for row in rows)
    target = HERE / "cases.tsv"
    if args.write:
        target.write_text(text)
    elif target.read_text() != text:
        problems.append("cases.tsv differs from a fresh interpretation")
    by_action = {}
    for row in rows:
        by_action.setdefault(int(row[1]), set()).add((row[5], row[6]))
    print("cases %d, pushed %d, problems %d" % (len(rows), sum(r[4] == "pushed" for r in rows), len(problems)))
    print("action id -> Action tag word / variant:",
          " ".join("%d:%s" % (a, "/".join("%s=%s" % t for t in sorted(v))) for a, v in sorted(by_action.items())))
    by_name = {row[0]: row[7] for row in rows}
    lookup = {name: (raw, ctx58) for name, raw, ctx58 in cases()}
    for cname, at, value, expect in CONTROLS:
        changed = [n for n in expect if evaluate(image, *lookup[n], patches={at: value})["json"] != by_name[n]]
        print("control %s (%#x=%#04x): %d of %d JSON outputs changed" % (cname, at, value, len(changed), len(expect)))
        if sorted(changed) != sorted(expect):
            problems.append("control %s not detected" % cname)
    for p in problems:
        print("FAIL", p)
    if problems:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
