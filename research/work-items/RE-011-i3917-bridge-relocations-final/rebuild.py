#!/usr/bin/env python3
"""Fill and audit the last relocation fields of the bridge windows (#3917).

Usage: rebuild.py --check | --self-test | --write | --apply | --copies. The code is in RE-001-node115-relocation-engine/engine.py.
"""
import json
import struct
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
                       / "research/work-items/RE-001-node115-relocation-engine"))
import engine  # noqa: E402


def operands(image, start):
    """{offset: (address, length)} of the operands of the function at start that are relative to the instruction. The length
    is the constant that the next instruction loads (mov r32, imm32), as rustc does for a string slice, or None."""
    code = image.read(start, image.starts[start])
    return {off: (start + end + struct.unpack_from("<i", code, off)[0],
                  struct.unpack_from("<I", code, end + 1)[0] if end + 5 <= len(code) and code[end] >> 3 == 0x17 else None)
            for off, (form, end, _) in engine.decode(code, start)[0].items() if form in ("rip", "branch")}


def text(image, va, size):
    if image.section(va) != ".rodata":
        return ""
    raw = image.read(va, min(size or 24, 64))
    return raw[:next((i for i, b in enumerate(raw) if not 32 <= b < 127), len(raw))].decode()


def copies():
    """Rows that reuse the compiled body of another window: does every text operand start like the one of that window, and
    has every callee the same body outside its own operands? The strings have no terminator: without a length in the code only three letters are compared."""
    image, files, count = engine.Image(), engine.Files(), Counter()
    rows = json.loads((HERE / "previous.json").read_text(encoding="utf-8"))["windows"]
    copied = {r["start"]: engine.lineage(files, r) for r in rows if r["id"].startswith(("node115-dcopy-", "node115-xcopy-"))}
    makers = {}
    for _, doc in engine.shards():
        for w in doc["windows"]:
            if w["target"] == "node115" and not w["id"].startswith(("node115-dcopy-", "node115-xcopy-")):
                for body in engine.lineage(files, w):
                    makers.setdefault(body, set()).add(w["start"])
    for start, bodies in sorted(copied.items()):
        mine, best = operands(image, start), None
        for maker in sorted(set().union(*(makers.get(b, set()) for b in bodies)) - {start}):
            other = operands(image, maker)
            if set(other) != set(mine):
                continue
            words, calls = [], []
            for off, (va, size) in mine.items():
                a, b = (image.got.get(x, image.plt.get(x, x)) for x in (va, other[off][0]))
                if a in image.starts:
                    if b not in image.starts or b not in image.copies(a):
                        calls.append(off)
                    continue
                s, t = text(image, va, size), text(image, *other[off])
                n = 64 if size and other[off][1] else 3
                if s and t and (n == 64 or min(len(s), len(t)) > 2) and s[:n] != t[:n]:
                    words.append((off, s, t))
            if best is None or (len(words), len(calls)) < best[0]:
                best = (len(words), len(calls)), maker, words
        if best is None:
            count["no source window registered"] += 1
            continue
        count["another text" if best[0][0] else "same texts, %s" % ("another callee body" if best[0][1] else "same callee bodies")] += 1
        for off, s, t in best[2]:
            print("%#x+%d reads %r, the source window %#x reads %r" % (start, off, s, best[1], t))
    print(json.dumps({"copied rows": len(copied), **dict(sorted(count.items()))}, indent=1))


if __name__ == "__main__":
    if sys.argv[1:] == ["--copies"]:
        copies()
    else:
        engine.main(packet=HERE)
