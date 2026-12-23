"""Interpret #115 Exchange map reader 0x2fd7260 on {multi_sig_tracker: value} (field 35).

Offline: the ELF bytes are only read and interpreted with tools/x86_115.py; the
binary is never executed. This reuses the one-entry map harness of
RE-012-i11358-state-file-guards/emulate.py (scalars harness, relocated
pointers, chrono error stubs, own-result reader marker) and adds:

- The MultiSigTracker reader 0x33c1930 (arm 0x2fd7d0a) returns
  Result<MultiSigTracker, Error> with a dword discriminant at rsp+0xb38
  (1 = Err), not the tag-9 convention; its target is marked in Machine.slots
  as the guards harness does for 0x32a9920. The call itself stays real.
- Its map and set readers allocate: the jemalloc slots 0x64df480 (alloc),
  0x64df590 (aligned alloc), 0x64df588/0x64df580 (realloc) and 0x64df4a0
  (dealloc) are served by a bump allocator, as in
  RE-004-i3908-quote-token-status/emulate.py; 0x64df490 must not be called.
- memcpy/memmove (GOT 0x64df508/0x64df568) copy; memcmp (GOT 0x64dfb50) is
  loaded into a register by the insertion sort 0x4371a50 and called through
  it, so the slot itself gets a stub address.
- psllq xmm, imm8 (66 0f 73 /6) at 0x374cbe6 is not decoded by the shared
  interpreter; it is done here (each 64-bit lane shifted left).
"""
import importlib.util
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "guards_emulate", HERE.parent / "RE-012-i11358-state-file-guards" / "emulate.py")
guards = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guards)

TRACKER = 0x33C1930
OWN_RESULT = "Result<MultiSigTracker, Error>: dword 0 Ok / 1 Err"
ALLOC, ALIGNED, DEALLOC, REALLOC, AREALLOC, UNEXPECTED = 0x64DF480, 0x64DF590, 0x64DF4A0, 0x64DF588, 0x64DF580, 0x64DF490
MEMCPY, MEMMOVE = 0x64DF508, 0x64DF568
MEMCMP = 0x64DFB50   # GOT slot of memcmp, loaded into a register by the sort 0x4371a50
BUMP = X.HEAP_BASE + 0x100000

base = guards.times.base

def _psllq(m, pc):
    """66 0f 73 /6 ib, register operand, no REX: psllq xmm, imm8 (each qword lane shifted left)."""
    raw = bytes(m.read_code(pc, 5))
    if raw[:3] != b"\x66\x0f\x73" or raw[3] >> 6 != 3 or raw[3] >> 3 & 7 != 6:
        raise X.Halt("not psllq at %#x" % pc)
    reg, n = raw[3] & 7, raw[4]
    v = m.xmm[reg]
    lanes = [0 if n > 63 else ((v >> s & X.MASK[8]) << n) & X.MASK[8] for s in (0, 64)]
    m.xmm[reg] = lanes[0] | lanes[1] << 64
    return pc + 5


PSLLQ = (0x374CBE6,)
for _pc in PSLLQ:
    base.PC_HOOKS[_pc] = lambda m, row, pc=_pc: _psllq(m, pc)

class Reader(guards.Reader):
    def __init__(self, image):
        super().__init__(image)
        inner, rel, outer = self._machine, self.rel, self
        class Machine(inner):
            def __init__(m, *a, **k):
                super().__init__(*a, **k)
                m.slots[TRACKER] = OWN_RESULT
                for slot, hook in ((ALLOC, outer._alloc), (ALIGNED, outer._alloc), (DEALLOC, outer._dealloc),
                                   (REALLOC, outer._realloc), (AREALLOC, outer._realloc)):
                    m.memory.statics[slot] = rel[slot]
                    m.slots[rel[slot]] = hook
                m.memory.statics[UNEXPECTED] = rel[UNEXPECTED]
                m.slots[rel[UNEXPECTED]] = outer._unexpected
                for n, slot in enumerate((MEMCPY, MEMMOVE)):
                    fake = 0x7E0000000 + 0x100 * n
                    m.memory.statics[slot] = fake
                    m.slots[fake] = outer._memcpy
                m.memory.statics[MEMCMP] = 0x7E0000200
                m.slots[0x7E0000200] = base._memcmp
        self._machine = Machine

    def _alloc(self, m):
        at = (self.bump + 15) & ~15
        size = m.regs[X.RDI]
        self.bump = at + max(size, 1)
        self.allocs.append((at, size))
        m.regs[X.RAX] = at
    def _realloc(self, m):
        old, new = m.regs[X.RDI], m.regs[X.RSI]
        at = (self.bump + 15) & ~15
        self.bump = at + max(new, 1)
        m.memory.copy(at, old, new)
        self.allocs.append((at, new))
        m.regs[X.RAX] = at
    def _dealloc(self, m):
        self.frees.append(m.regs[X.RDI])
    def _unexpected(self, m):
        raise X.Halt("unexpected allocator slot")
    def _memcpy(self, m):
        m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]

    def run(self, value, limit=4000000, patches=None):
        return self.run_named("multi_sig_tracker", value, limit=limit, patches=patches)

    def run_named(self, name, value, limit=4000000, patches=None):
        self.bump, self.allocs, self.frees = BUMP, [], []
        res = super().run(name, value, limit=limit, patches=patches)
        res.allocs, res.frees = list(self.allocs), list(self.frees)
        return res
