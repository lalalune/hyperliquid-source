"""Interpret #115 Exchange map reader 0x2fd7260 on {name: value} for the Time fields.

Offline: the ELF bytes are only read and interpreted with tools/x86_115.py; the
binary is never executed. This reuses the one-entry map harness of
RE-012-i11358-state-file-scalars/emulate.py and adds two things the Time path
needs:

- R_X86_64_RELATIVE pointers are visible to data reads. The chrono format
  items at 0x6405668..0x6405818 hold pointers (literal text) that only exist
  after relocation; the shared memory model reads file bytes, so every
  relative relocation of .rela.dyn is entered in the static overlay.
- 0x30464c0 (rmp_serde Error::custom for a chrono ParseError, kind in sil,
  message chosen through jump table 0x660144) allocates; it is stubbed: it
  records the kind byte and writes rmp_serde error tag 6, as its tail at
  0x30465a8 does.
- 0x30273d0 (drop of the discarded `invalid type: bytes` error on the
  invalid-UTF-8 branch at 0x2f702ed) frees; it is stubbed as a no-op and the
  call is recorded.
"""
import importlib.util
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "scalars_emulate", HERE.parent / "RE-012-i11358-state-file-scalars" / "emulate.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

PARSE_ERROR = 0x30464C0     # Error::custom(chrono::ParseError), kind = sil
DROP_ERROR = 0x30273D0      # drop_in_place of an rmp_serde error (frees)
RSI = X.RSI
RDI = X.RDI

class Reader(base.Reader):
    def __init__(self, image):
        super().__init__(image)
        relative = dict(self.rel)
        stub = self._parse_error
        drop = self._drop

        class Machine(X.Machine):
            def __init__(m, *a, **k):
                super().__init__(*a, **k)
                m.memory.statics.update(relative)
                m.calls[PARSE_ERROR] = stub
                m.calls[DROP_ERROR] = drop
        self._machine = Machine
        self.kinds = []
        self.drops = 0

    def _parse_error(self, m):
        self.kinds.append(m.regs[RSI] & 0xFF)
        m.memory.write(m.regs[RDI], 1, 6)

    def _drop(self, m):
        self.drops += 1

    def run(self, name, value, limit=2000000, patches=None):
        saved = base.Machine
        base.Machine = self._machine
        self.kinds = []
        self.drops = 0
        try:
            res = super().run(name, value, limit=limit, patches=patches)
        finally:
            base.Machine = saved
        res.kinds = list(self.kinds)
        res.drops = self.drops
        return res
