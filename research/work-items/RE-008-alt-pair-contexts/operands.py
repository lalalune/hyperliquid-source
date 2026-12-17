"""Print the callees and text operands of #115 functions: operands.py ADDRESS..."""
import re
import struct
import sys
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(ROOT / "research/work-items/RE-008-alt-state-decoders"))
import census  # noqa: E402


def text(t, a, n=48):
    ro = t.sec[".rodata"]
    return t.read(a, n) if ro[0] <= a < ro[0] + ro[2] else None


def operands(t, a):
    """(offset, kind, destination, text) of each near call to a function start and each rip-relative lea."""
    code = t.read(a, t.fde[a] - a)
    out = []
    for m in re.finditer(rb"(?=[\xe8\xe9](....))", code, re.S):
        d = a + m.start() + 5 + struct.unpack("<i", m[1])[0]
        if d in t.fde:
            out.append((m.start(), "call", d, t.fde[d] - d))
    for m in re.finditer(rb"(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](....))", code, re.S):
        d = a + m.start() + 7 + struct.unpack("<i", m[1])[0]
        s = text(t, d)
        if s is None and d in t.rel:
            s = text(t, t.rel[d])
        if s is not None and s[:12].isascii() and all(32 <= c < 127 for c in s[:8]):
            length = code.find(b"\xb9", m.start(), m.start() + 24)    # mov ecx, length of a name argument
            size = struct.unpack_from("<I", code, length + 1)[0] if length >= 0 else None
            out.append((m.start(), "text", d, s[:size] if size and size < 48 else s))
    return sorted(out, key=lambda x: x[0])


if __name__ == "__main__":
    target = census.Target()
    for arg in sys.argv[1:]:
        start = int(arg, 0)
        print(hex(start), target.fde[start] - start, "bytes")
        for off, kind, dest, what in operands(target, start):
            print("  +%#x %s %#x %s" % (off, kind, dest, what))
