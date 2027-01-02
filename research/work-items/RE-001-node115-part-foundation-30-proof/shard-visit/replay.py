"""Follow the shard dispatch, including slow lock return and tail unlock."""
from pathlib import Path
import itertools
import runpy

HERE = Path(__file__).resolve().parent
arena = runpy.run_path(str(HERE.parent / "deferred-visit/replay.py"))
from verify import TARGET, MASK, ELFFile, show, dest


def load():
    parent = arena["load"]()
    if not (dest(parent[0x6361277]) == 0x63c0430):
        raise AssertionError()
    with TARGET.open("rb") as f:
        elf = ELFFile(f)
        code = {}
        for record in [(0x391288, 0x63c0430, 28), (0x3903ec, 0x63b9440, 129)]:
            code.update(arena["pair"].body(elf, *record))
        for i in code.values():
            show(i)
        return code


def trace(code, enabled, status, last, count, busy, update):
    # Relative to arena+0x2998, the dispatch argument.
    hpa = 0xf3b0
    fields = [hpa + n for n in (0x68, 0x70, 0x78, 0xa8)]
    mem = dict(zip(fields, (count, last, count, busy)))
    mem[0x10] = enabled
    log = []

    def state():
        return ",".join(str(mem[k]) for k in fields)

    def event(target, r, m):
        label, arg = {
            0x63f17b0: ("TryLock", hpa+0x80),
            0x63bf680: ("SlowLock", hpa+0x40),
            0x63b7900: ("Work", 42),
            0x63f0b70: ("Unlock", hpa+0x80),
        }[target]
        if not (r["rdi"] == arg):
            raise AssertionError()
        if label == "Work":
            if not ((r["rsi"], r["rdx"]) == (hpa, 1)):
                raise AssertionError()
        log.append(f"{label}({state()})")
        if label == "SlowLock" and update:
            m[fields[0]], m[fields[1]], m[fields[2]] = 11, 42, 17
        return status

    arena["project"](code, 0x63c0430, mem, event)
    return " ".join(log+[state()])


if __name__ == "__main__":
    inputs = list(itertools.product([0, 1, 255], [0, 16, 0xffffffff], [0, 42],
                                    [0, MASK], [0, 7], [0, 1]))
    arena["compare"](load(), inputs, trace, [(0x63c043a, "74"), (0x63b9469, "74"),
                        (0x63b9474, "75"), (0x63b94b8, "c683a800000000")], HERE/"probe.rs")
