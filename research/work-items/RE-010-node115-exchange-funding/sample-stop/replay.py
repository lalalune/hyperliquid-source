"""Stop the existing two static caller traces at selected collector entries."""
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "paired-sampling"))
from types import ModuleType

fixture = Path(sys.path[0]) / "sample.py"
source = fixture.read_text()
assert source.count("m.reset(0x22000)") == 1
sample = ModuleType("sample")
sample.__file__ = str(fixture)
exec(compile(source.replace("m.reset(0x22000)", "m.reset()"), str(fixture), "exec"), vars(sample))

original = sample.fragment


class Boundary(Exception):
    pass


def trace(args, second, changes=None):
    calls = 0
    halted = False
    target = 0x231e120 if second else 0x5b32600

    def observe(cpu, start, ends, limit):
        nonlocal halted
        if start not in (0x54b757a, 0x2be07a4):
            return original(cpu, start, ends, limit)
        collect = cpu.calls[target]

        def visit(c):
            nonlocal calls
            calls += 1
            if calls == args[-1] + 1:
                raise Boundary
            collect(c)

        cpu.calls[target] = visit
        try:
            return original(cpu, start, ends, limit)
        except Boundary:
            halted = True

    sample.fragment = observe
    try:
        out = sample.run(*args[:-1], second, changes)
    finally:
        sample.fragment = original
    assert out[3] == calls - halted
    return [2 if halted else out[0], out[1], out[2], calls, *out[6:]]


for va in (0x54b66b0, 0x2bdf8f0, 0x5b32600, 0x231e120):
    print("FDE", *map(hex, sample.img.exact_fde(va)))
counts = Counter()
for last in (0, 1):
    for n, m in ((3, 3), (3, 2), (2, 3), (0, 1)):
        for mask in range(4):
            for first in (0, 7):
                for stop in range(4):
                    args = ((1970 << 13 | 17, 1, 1), 1000, last, n, m, mask, first, stop)
                    a = trace(args, False)
                    assert a == trace(args, True)
                    counts[a[0]] += 1
                    print(*args[0], *args[1:], *a)
print("skip normal stop", *(counts[i] for i in range(3)))
for second, addr in enumerate((0x54b7714, 0x2be0944)):
    args = ((1970 << 13 | 17, 1, 1), 1000, 0, 3, 3, 3, 7, 2)
    assert sample.img.blob[sample.img.offset(addr+2)] == 0x2c
    a = trace(args, second)
    b = trace(args, second, {addr+2: 0x1c})
    assert a != b
    print("store source mutation", hex(addr), a, b)
