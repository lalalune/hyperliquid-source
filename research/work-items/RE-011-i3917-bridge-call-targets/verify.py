"""List what the counted bridge functions of node 115 call and reference, and what has no window yet."""
import argparse
import bisect
import collections
import csv
import itertools
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
sys.path[:0] = [str(ROOT / "tools"), str(ITEMS / "RE-001-node115-function-owners")]
from byte_progress import load_registry, require
import decode
import json

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BINARY = ROOT / "artifacts/node/115/hl-node"
INVENTORY = ITEMS / "RE-011-i3917-bridge-function-inventory/inventory.tsv"
JUMP = re.compile(r"^\s*([0-9a-f]+):\t(?:notrack )?(call|j\w+)\s+([0-9a-f]+)\b")
OPERAND = re.compile(r"^\s*([0-9a-f]+):\t.*# ([0-9a-f]+)\b")


def data_windows():
    index = json.loads((ROOT / "research/data-windows.json").read_text(encoding="utf-8"))
    rows = list(index["data_windows"])
    for shard in index["shards"]:
        rows += json.loads((ROOT / shard).read_text(encoding="utf-8"))["data_windows"]
    return [(w["address"], w["address"] + w["size"]) for w in rows if w["target"] == "node115"]


class Cover:
    def __init__(self, spans):
        self.spans = sorted(spans)
        self.starts = [a for a, _ in self.spans]
        self.reach = list(itertools.accumulate((b for _, b in self.spans), max))

    def __contains__(self, at):
        i = bisect.bisect_right(self.starts, at) - 1
        while i >= 0 and self.reach[i] > at:
            if self.spans[i][1] > at:
                return True
            i -= 1
        return False


def decoded(function):
    """Edges of one function from the FDE decoder of RE-001-node115-function-owners."""
    start, end = function[:2]
    jumps = {(at, to) for at, _, to in function[4] if not start <= to < end or to == start}
    return jumps, {(at, to) for at, _, to in function[5] if not start < to < end}


def disassembled(start, end):
    """The same edges read from the text of objdump."""
    text = subprocess.run(["objdump", "-d", "--no-show-raw-insn", f"--start-address={start}",
                           f"--stop-address={end}", str(BINARY)], check=True, capture_output=True, text=True).stdout
    jumps, operands = set(), set()
    for line in text.splitlines():
        if m := JUMP.match(line):
            at, to = int(m[1], 16), int(m[3], 16)
            if not start <= to < end or to == start:
                jumps.add((at, to))
        elif m := OPERAND.match(line):
            at, to = int(m[1], 16), int(m[2], 16)
            if not start < to < end:
                operands.add((at, to))
    return jumps, operands


def targets_only(edges):
    return {to for _, to in edges}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = decode.Image()  # Checks the digest of the binary.
    require(decode.SHA == SHA, "target")
    functions = {f[0]: f for f in decode.load()}
    rows = list(csv.DictReader(INVENTORY.open(), delimiter="\t"))
    counted = {int(r["start_va"], 16) for r in rows if r["set"] in "ABCEM"}
    code = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
    window = {w["start"]: w for w in code}
    got, _, size, _ = image.sections[".got"]

    calls, data, imports = collections.defaultdict(set), collections.defaultdict(set), set()
    extra = collections.Counter()
    for start in sorted(counted):
        jumps, operands = decoded(functions[start])
        found = disassembled(start, functions[start][1])
        require(targets_only(jumps) == targets_only(found[0]), f"calls of {start:#x}")
        # The decoder keeps address loads and GOT reads. objdump also shows constants that are read in place.
        require(targets_only(operands) <= targets_only(found[1]), f"operands of {start:#x}")
        extra[len(targets_only(found[1]) - targets_only(operands))] += 1
        for to in targets_only(jumps):
            calls[to].add(start)
        for to in targets_only(found[1]):
            if got <= to < got + size:
                value = image.relative.get(to)
                if value is None:
                    imports.add(to)
                    continue
                to = value
            (calls if to in functions else data)[to].add(start)
    for start in counted:
        calls[start].discard(start)
    calls = {to: users for to, users in calls.items() if users}

    state = collections.Counter()
    lines = ["kind\taddress\tbytes\tstate\tbridge_callers"]
    for to, users in sorted(calls.items()):
        kind = ("counted" if to in counted else "window" if to in window else
                "no window" if to in functions else "no FDE")
        state[kind] += 1
        if kind.startswith("no"):
            extent = functions[to][1] - to if to in functions else "-"
            lines.append(f"code\t{to:#x}\t{extent}\t{kind}\t{','.join(f'{u:#x}' for u in sorted(users))}")
    cover = Cover([(w["start"], w["end"]) for w in code] + data_windows())
    named = collections.Counter()
    for to, users in sorted(data.items()):
        section, = [n for n, (a, _, s, _) in image.sections.items() if a <= to < a + s] or ["-"]
        named[section, to in cover] += 1
        if to not in cover:
            lines.append(f"data\t{to:#x}\t-\tno window {section}\t{','.join(f'{u:#x}' for u in sorted(users))}")
    text = "\n".join(lines) + "\n"
    if args.write:
        (HERE / "open.tsv").write_text(text, encoding="utf-8")
    require((HERE / "open.tsv").read_text(encoding="utf-8") == text, "open.tsv drift")
    more = {n: c for n, c in sorted(extra.items()) if n}
    print(f"{len(counted)} counted functions; the decoder and objdump agree on the code targets of each")
    print(f"functions by number of constants that only objdump shows: {more}")
    print(f"code: {len(calls)} targets, {dict(sorted(state.items()))}, {len(imports)} imported symbols")
    for (section, covered), count in sorted(named.items()):
        print(f"data: {section} {count} addresses {'inside' if covered else 'outside'} a registered window")


if __name__ == "__main__":
    main()
