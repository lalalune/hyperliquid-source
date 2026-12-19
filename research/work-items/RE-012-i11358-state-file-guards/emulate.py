"""Interpret #115 Exchange map reader 0x2fd7260 on {name: value} for the guard fields.

Offline: the ELF bytes are only read and interpreted with tools/x86_115.py; the
binary is never executed. This reuses the one-entry map harness of
RE-012-i11358-state-file-times/emulate.py (itself the scalars harness plus
relocated pointers and the chrono error stubs; ErrDurGuard reads two Time
values with the same reader 0x2f6fa30) and changes one thing:

- The ErrDurGuard reader 0x32a9920 (field 11, arm 0x2fd820d) returns
  Result<ErrDurGuard, Error> with a dword discriminant at rsp+0xb38 (0 = Ok,
  1 = Err; `cmpl $0x1` at 0x2fd8251), not the tag-9 convention the base harness
  tests after a helper returns. Its target is entered in Machine.slots with a
  marker value so the base harness does not stop at its return; the call
  itself stays real (direct calls to targets in Machine.real are executed, and
  slots are consulted only for indirect calls, which no path makes to it). The
  reader then continues: Ok reaches the end of the map, Err returns through
  the reader's own error path.
"""
import importlib.util
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "times_emulate", HERE.parent / "RE-012-i11358-state-file-times" / "emulate.py")
times = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(times)

ERR_DUR_GUARD = 0x32A9920
OWN_RESULT = "Result<ErrDurGuard, Error>: dword 0 Ok / 1 Err"


class Reader(times.Reader):
    def __init__(self, image):
        super().__init__(image)
        inner = self._machine

        class Machine(inner):
            def __init__(m, *a, **k):
                super().__init__(*a, **k)
                m.slots[ERR_DUR_GUARD] = OWN_RESULT
        self._machine = Machine
