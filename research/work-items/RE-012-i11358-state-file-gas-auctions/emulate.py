"""Interpret #115 Exchange map reader 0x2fd7260 on {name: value} for the gas auction fields.

Offline: the ELF bytes are only read and interpreted with tools/x86_115.py; the
binary is never executed. This reuses the one-entry map harness of
RE-012-i11358-state-file-guards/emulate.py (scalars harness, relocated
pointers, chrono error stubs, own-result ErrDurGuard reader) and changes two
things:

- The GasAuction reader 0x3083660 (fields 28, 29, 30; arms 0x2fd943e,
  0x2fd9497, 0x2fd8f4d) returns Result<GasAuction, Error> whose first qword is
  the `end_gas_wei` Option discriminant (0 None, 1 Some) and 2 for Err
  (`cmpq $0x2, %rdx` at 0x2fda4bf), not the tag-9 convention the base harness
  tests after a helper returns. Its target is marked in Machine.slots so the
  base harness does not stop at its return; the call itself stays real. The
  reader's own Ok/Err branch then decides.
- 0x41fbc10 formats `invalid value {} for WeiPriv when visiting i64`
  (template 0x448f62) and allocates; it is stubbed like the Ntl constructor of
  the scalars harness: it records the i64 at (rsi) and writes rmp_serde error
  tag 6 at (rdi).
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

GAS_AUCTION = 0x3083660
WEI_ERROR = 0x41FBC10
WEI_TEMPLATE = 0x448F62
OWN_RESULT = "Result<GasAuction, Error>: qword 0/1 Ok (end_gas_wei tag) / 2 Err"


class Reader(guards.Reader):
    def __init__(self, image):
        super().__init__(image)
        inner = self._machine
        wei = self._wei_error

        class Machine(inner):
            def __init__(m, *a, **k):
                super().__init__(*a, **k)
                m.slots[GAS_AUCTION] = OWN_RESULT
                m.calls[WEI_ERROR] = wei
        self._machine = Machine
        self.wei = []

    def _wei_error(self, m):
        v = m.memory.read(m.regs[X.RSI], 8)
        self.wei.append(v - (1 << 64) if v >> 63 else v)
        m.memory.write(m.regs[X.RDI], 1, 6)

    def run(self, name, value, limit=2000000, patches=None):
        self.wei = []
        res = super().run(name, value, limit=limit, patches=patches)
        res.wei = list(self.wei)
        return res
