"""Interpret #115 Exchange map reader 0x2fd7260 on {name: value} for the small records.

Offline: the ELF bytes are only read and interpreted with tools/x86_115.py; the
binary is never executed. This reuses the one-entry map harness of
RE-012-i11358-state-file-gas-auctions/emulate.py and changes two things:

- The arm's own Ok/Err branch decides: every field reader in READERS is marked
  in Machine.slots so the base harness does not test its result for tag 9 (the
  Hip3Limits and Hip3BackstopLiquidatorParams results have no tag byte), and an
  error is read from 0x2fd7260's returned Result. The calls stay real.
- The allocator and the libc copies are modelled, so the string, byte and set
  paths run to their end: 0x6355830 (size in rdi), 0x635a7a0 (realloc: old
  pointer in rdi, size in rsi), 0x635de30 (free) and the imports memcpy,
  memmove and memset. Memory is handed out upwards from HEAP_BASE + 0x10000
  and never reused.
- 0x167a9c0 (hex text to bytes, used by the field-44 address reader) uses
  paddb and pminub, which the shared interpreter lacks: done here for the
  register forms in that function. It then chooses between an AVX2 routine
  (0x167ac00) and a byte loop by the cached CPU feature word at 0x6500098
  (0 = not detected yet, bit 15 = AVX2); the word is given as 1, so the byte
  loop runs.
- The stubbed error constructors of the earlier harnesses write only the error
  tag. Here a discarded error is dropped by real code (0x3d46050), so each stub
  also writes an empty String (capacity 0) whose length word is ERROR_MARK +
  its number in Run.errors: a returned error is matched to the constructor call
  that made it, and any other tag-6 error holds a real String.
"""
import importlib.util
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "gas_emulate", HERE.parent / "RE-012-i11358-state-file-gas-auctions" / "emulate.py")
gas = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gas)

# field index: the reader its arm calls
READERS = {7: 0x325EC80, 27: 0x31A1270, 42: 0x30DC610, 44: 0x307B170, 47: 0x2F782F0, 51: 0x30B6530, 54: 0x2F3E830}
CPU_FEATURES = 0x6500098
base = gas.guards.times.base
CONSTRUCTORS = {*base.FORMAT_ERRORS, base.STR_ERROR, base.NTL_ERROR, gas.WEI_ERROR}
ERROR_MARK = 0xE550000000
RESULT = X.HEAP_BASE + 0x4000       # the harness's out pointer: Result tag, error at +8
ALLOC, REALLOC, FREE = 0x6355830, 0x635A7A0, 0x635DE30
ARENA = X.HEAP_BASE + 0x10000


def _copy(m):
    dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
    if n:
        m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
    m.regs[X.RAX] = dst


def _set(m):
    dst, byte, n = m.regs[X.RDI], m.regs[X.RSI] & 0xFF, m.regs[X.RDX]
    if n:
        m.memory.put_bytes(dst, bytes([byte]) * n)
    m.regs[X.RAX] = dst


base.LIBC.update({"memcpy": _copy, "memmove": _copy, "memset": _set})


def _register_sse(image):
    """paddb (66 0f fc) and pminub (66 0f da), xmm register forms, in 0x167a9c0."""
    ops = {0xFC: lambda a, b: a + b & 0xFF, 0xDA: min}
    for pc in (0x167AA5F, 0x167AA67, 0x167AA73, 0x167AA7B):
        raw = bytes(image.blob[image.offset(pc):image.offset(pc) + 4])
        if raw[:2] != b"\x66\x0f" or raw[2] not in ops or raw[3] >> 6 != 3:
            raise X.EvidenceError("SSE form at %#x" % pc)

        def hook(m, _row, pc=pc, op=ops[raw[2]], dst=raw[3] >> 3 & 7, src=raw[3] & 7):
            a, b = m.xmm[dst].to_bytes(16, "little"), m.xmm[src].to_bytes(16, "little")
            m.xmm[dst] = int.from_bytes(bytes(op(x, y) for x, y in zip(a, b)), "little")
            return pc + 4
        base.PC_HOOKS[pc] = hook


class Heap:
    """Bump allocator; keeps each block's size so realloc can copy."""

    def __init__(self):
        self.next = ARENA
        self.size = {}

    def take(self, size):
        at = self.next
        self.next += (size + 0x1F) & ~0xF
        if self.next > X.HEAP_BASE + X.HEAP_SIZE:
            raise X.Halt("arena exhausted")
        self.size[at] = size
        return at

    def alloc(self, m):
        m.regs[X.RAX] = self.take(m.regs[X.RDI])

    def realloc(self, m):
        old, size = m.regs[X.RDI], m.regs[X.RSI]
        new = self.take(size)
        keep = min(size, self.size[old])
        if keep:
            m.memory.put_bytes(new, m.memory.bytes_at(old, keep))
        m.regs[X.RAX] = new

    def free(self, m):
        if self.size.pop(m.regs[X.RDI], None) is None:
            raise X.Halt("free of an unknown pointer")


class Calls(dict):
    """Call hooks; wraps the error constructors so that each call is recorded."""

    def __init__(self, base, errors):
        super().__init__()
        self.errors = errors
        for k, v in base.items():
            self[k] = v

    def __setitem__(self, target, hook):
        if target in CONSTRUCTORS:
            inner = hook

            def hook(m):
                at, size, custom, args = m.regs[X.RDI], m.regs[X.RDX], m.regs[X.RSI], m.regs[X.RSI]
                record = {"target": target}
                if target == base.STR_ERROR:
                    record["text"] = m.memory.bytes_at(custom, size).decode()
                elif target in base.FORMAT_ERRORS:
                    args = m.memory.read(m.regs[X.RDX], 8)
                    record["template"] = m.regs[X.RSI]
                    record["args"] = m.memory.bytes_at(args, 0x18)
                else:
                    v = m.memory.read(args, 8)
                    record["i64"] = v - (1 << 64) if v >> 63 else v
                inner(m)
                m.memory.write(at + 8, 8, 0)
                m.memory.write(at + 16, 8, 1)
                m.memory.write(at + 24, 8, ERROR_MARK + len(self.errors))
                self.errors.append(record)
        super().__setitem__(target, hook)


class Reader(gas.Reader):
    def __init__(self, image):
        super().__init__(image)
        inner = self._machine
        _register_sse(image)

        class Machine(inner):
            def __init__(m, *a, **k):
                super().__init__(*a, **k)
                heap = m.heap = Heap()
                m.errors = []
                m.calls = Calls(m.calls, m.errors)
                m.slots.update({t: "own result" for t in READERS.values()})
                m.memory.statics[CPU_FEATURES] = 1
                for table in (m.slots, m.calls):
                    table.update({ALLOC: heap.alloc, REALLOC: heap.realloc, FREE: heap.free})
        self._machine = Machine

    def run(self, name, value, limit=2000000, patches=None):
        res = super().run(name, value, limit=limit, patches=patches)
        res.record = res.text = None
        if res.status == "returned" and res.error[0] == 6:
            memory = res.m.memory
            _, ptr, size = (memory.read(RESULT + 16 + 8 * i, 8) for i in range(3))
            if size >= ERROR_MARK:
                res.record = res.m.errors[size - ERROR_MARK]
            else:
                res.text = memory.bytes_at(ptr, size).decode()
        return res
