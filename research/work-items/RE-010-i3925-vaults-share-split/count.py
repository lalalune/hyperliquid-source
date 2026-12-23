"""Test a counted walk with either copied or borrowed keys, in fresh directories."""
from pathlib import Path
import shutil
import sys

from rebuild import compile_probe, edit, extend, two_units


def build(out):
    two_units(out, True, True)
    extend(out)
    module = out / 'src/base/src/vault.rs'
    copied = edit(module.read_text(), 'children.iter()', 'children.iter().take(children.len())')
    copied = edit(copied, 'if overflow {', 'if overflow {\n            std::hint::cold_path();')
    borrowed = edit(copied, 'let child = *child;', '')
    borrowed = edit(borrowed, 'vault_amount(view, &child)', 'vault_amount(view, child)')
    for name, source in [('counted', copied), ('borrowed', borrowed)]:
        module.write_text(source)
        compile_probe(out, 1)
        shutil.copyfile(out / 'probe1', out / name)


if __name__ == '__main__':
    for directory in sys.argv[1:]:
        build(Path(directory))
