"""w15 additions to the w14 CFI model (../RE-002-i11364-elf-layout-data-w14-cfi-synth/cfi.py).

MIT. synth() is w14's synth with one more LSDA rule: a direct call or jump to the _Unwind_Resume PLT
stub predicts an LSDA. Only a cleanup landing pad resumes unwinding. Such a pad often follows a call
that never returns, so w14's fall-through edge reaches it and its unreachable-block rule misses it.
The call-frame program itself is w14's, unchanged.
"""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    'w14_cfi', Path(__file__).resolve().parents[1] / 'RE-002-i11364-elf-layout-data-w14-cfi-synth' / 'cfi.py')
w14 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(w14)
Fail = w14.Fail
MD = w14.MD


def calls(code, start, target):
    """True if the code linked at start has a direct call or jmp to the address target."""
    return any(m in ('call', 'jmp') and o.startswith('0x') and start + int(o, 16) == target
               for _, _, m, o in MD.disasm_lite(code, 0))


def synth(code, start, rodata, resume=None):
    """(CFA program without padding, predicted has-LSDA); resume is the _Unwind_Resume stub address."""
    prog, pads = w14.synth(code, start, rodata)
    return prog, pads or (resume is not None and calls(code, start, resume))
