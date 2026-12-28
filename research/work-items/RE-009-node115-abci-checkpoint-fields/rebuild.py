"""Offline builds of the checkpoint field witnesses. Never executes the node."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent

# Same-width wrong keys should evade a code-only comparison. The shape control
# changes a real serialized value in each of the three field types.
VARIANTS = {
    'keys': [('mdb: Wei,', 'bad: Wei,'), ('scri: bool,', 'flag: bool,'), ('pma: UsdcNtli,', 'amt: UsdcNtli,')],
    'shape': [('    a: bool,\n    #[serde(rename = "A")]\n    amount: Option<Duration>,','    a: bool,\n    #[serde(rename = "A")]\n    amount: Duration,'),
              ('ape: bool,', 'ape: u64,'), ('dp: bool,', 'dp: u64,')],
}


def compile_probe(root, tests=False):
    cmd = ['cargo', '+1.95.0', 'test' if tests else 'build',
           '--release', '--locked', '--offline', '-p', 'app', '-j1',
           '--manifest-path', root/'probe/Cargo.toml', '--target-dir', root/'target']
    subprocess.run(cmd, check=True, env=dict(os.environ, RUSTFLAGS='-Csave-temps',
                   RAYON_NUM_THREADS='1', RUST_TEST_THREADS='1'))


def controls(root):
    """Use a single locked dependency build, retaining all codegen units per variant."""
    src = root/'probe/app/src/main.rs'
    base = src.read_text(encoding="utf-8")
    for variant, changes in VARIANTS.items():
        new = base
        for old, replacement in changes:
            if new.count(old) != 1:
                raise ValueError(old)
            new = new.replace(old, replacement)
        src.write_text(new, encoding="utf-8")
        compile_probe(root)
        out = root/variant
        out.mkdir()
        for obj in (root/'target/release/deps').glob('app-*.rcgu.o'):
            shutil.copyfile(obj, out/obj.name)
    src.write_text(base, encoding="utf-8")


def main(out):
    for name in ('first', 'second'):
        root = out/name
        shutil.copytree(HERE/'probe', root/'probe', ignore=shutil.ignore_patterns('target'))
        if name == 'first':
            controls(root)
        compile_probe(root)
    compile_probe(out/'second', tests=True)


if __name__ == '__main__':
    main(Path(sys.argv[1]))
