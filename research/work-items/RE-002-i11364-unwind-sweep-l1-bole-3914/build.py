"""RE-002 #11364 #3914. Keep both drop probes and the BOLE simulator in the original workspace."""
from pathlib import Path
import runpy
import shutil
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/'RE-001-i3914-bole-three-attempt-5491190'


def stage(path):
    shutil.copytree(BASE/'harness', path/'harness')
    shutil.copyfile(BASE/'check.py', path/'check.py')
    src = path/'harness/l1/src'
    user = src/'bole/user_state.rs'
    sim = src/'bole/sim.rs'
    # Group the existing two-user cleanup consumer with the user type.
    text = sim.read_text(encoding="utf-8")
    start = text.index('#[inline(never)]\nfn drop_two')
    end = text.index('#[inline(never)]\npub fn keep')
    cleanup = text[start:end].replace('fn drop_two', 'pub(crate) fn drop_two')
    sim.write_text(text[:start]+text[end:], encoding="utf-8")
    # Coordinates below are measured inputs. rustc generates each Location.
    before, after = user.read_text(encoding="utf-8").split('    let eq = equity(reserve)?;')
    user.write_text(before + '\n'*(238-before.count('\n')) + '    let eq = '.ljust(43) +
                    'equity(reserve)?;' + after + '\n' + cleanup.replace('    black_box', '    std::hint::black_box'), encoding="utf-8")
    qty = src/'qtys/mod.rs'
    base, addition = qty.read_text(encoding="utf-8").split('checked_arithmetic!(Units);')
    base += 'macro_rules! add_wei {\n    () => {' + addition + '    };\n}\n'
    qty.write_text(base + '\n'*(834-base.count('\n')) + 'checked_arithmetic!(Units);\nmod impl_wei;\n', encoding="utf-8")
    (qty.parent/'impl_wei.rs').write_text('use super::*;\n\n// Saturating addition of two wei amounts.\n'
                                        '// The overflow path reports its own caller.\n\nadd_wei!();\n', encoding="utf-8")


def build(path):
    stage(path)
    runpy.run_path(str(path/'check.py'))['build'](path/'build')


if __name__ == '__main__':
    build(Path(sys.argv[1]).resolve())
