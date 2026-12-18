"""Prepare a disposable, offline build of the alternate inline policy."""
import shutil
from pathlib import Path
import sys

base = Path('research/work-items/RE-008-alt-oracle-hip3-template/harness')
out = Path(sys.argv[1])
vendor = Path('src/node-runtime/vendor')
assert out.resolve().parent == Path('work').resolve()
shutil.copytree(base, out/'trial')
shutil.copytree(vendor/'serde_core-1.0.229', out/'core')
shutil.copytree(vendor/'serde_derive-1.0.229', out/'derive')
manifest = out/'trial/Cargo.toml'
text = manifest.read_text().replace('../../../../src/', '../../../src/')
for crate, short in [('serde_core','core'), ('serde_derive','derive')]:
    path = f'../../../src/node-runtime/vendor/{crate}-1.0.229'
    assert text.count(path) == 1
    text = text.replace(path, '../'+short)
manifest.write_text(text)


def annotate(file, signature, line, attr):
    path = out/'core/src/de'/file
    lines = path.read_text().splitlines(keepends=True)
    method = lines[line-1]
    assert method.strip().startswith(signature), (line, method)
    indent = method[:len(method)-len(method.lstrip())]
    lines.insert(line-1, f'{indent}#[{attr}]\n')
    path.write_text(''.join(lines))


# Insert from bottom to top to preserve original line coordinates.
annotate('value.rs', 'fn next_element_seed<V>', 1090, 'inline(always)')
annotate('value.rs', 'fn deserialize_any<V>', 298, 'inline(always)')
annotate('mod.rs', 'fn visit_u8<E>', 1422, 'inline')
