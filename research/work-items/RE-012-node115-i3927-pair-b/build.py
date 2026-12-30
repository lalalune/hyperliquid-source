"""Build the small, std-only RE-005 probes serially. Never run their executables."""
import ast
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
WORK = HERE.parents[2] / 'work/i3927-pair-b'
DEBUG = 'transport_runtime'
DISPLAY = 'transport_runtime_w2'
PROBES = {
    DEBUG: ('', '93d7b2750709181ece247a99c0af84f4a4c88ae30f5c8cdd5dce4730e1e2c198'),
    DISPLAY: ('-wave2', '450067a638730cfaa072182647fa82cdadc3aa63b77c8ccb637d6dce6cfded2e'),
}
# Wording already present in src/node-runtime/src/error.rs. Keep both arguments in order.
CHANGES = {
    'Could not query client blocks for rounds {}-{}': 'Could not query client block range {}-{}',
    'L1 hash height mismatch computed={} quorum={}': 'L1 hash height mismatch: state={} quorum={}',
}


def build(out, crate, corrected):
    suffix, digest = PROBES[crate]
    script = HERE.parent / f'RE-005-node115-transport-runtime-logic{suffix}-byte-matches/verify.py'
    data = script.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f'changed source {script.parent.name}')
    probes = {n.targets[0].id: ast.literal_eval(n.value) for n in ast.parse(data).body
              if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
              and n.targets[0].id.endswith('_RS')}
    out.mkdir()
    cmd = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=true']
    args = []
    for lib, key in [('bincode_fork', 'BINCODE_FORK_LIB_RS'), ('dep_types', 'DEP_TYPES_RS')]:
        if key in probes:
            (out / (lib + '.rs')).write_text(probes[key], encoding="utf-8")
            subprocess.run(cmd + ['--crate-type=rlib', '-Cembed-bitcode=yes', lib + '.rs'],
                           cwd=out, check=True)
            args += ['--extern', lib + '=lib' + lib + '.rlib']
    source = probes['MAIN_RS' if crate == DISPLAY else 'NODE_RUNTIME_MAIN_RS']
    if corrected:
        for old, new in CHANGES.items():
            if source.count(old) != 1:
                raise ValueError(old)
            source = source.replace(old, new)
    (out / 'main.rs').write_text(source, encoding="utf-8")
    subprocess.run(cmd + ['--crate-name=' + crate, '--crate-type=bin', '-Clto=thin',
                          '-Ccodegen-units=16', '-Csave-temps', *args, 'main.rs'], cwd=out, check=True)


if __name__ == '__main__':
    WORK.mkdir(parents=True, exist_ok=True)
    os.environ.update(TMPDIR=str(WORK), CARGO_BUILD_JOBS='1', CARGO_NET_OFFLINE='true')
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    root = Path(tempfile.mkdtemp(dir=WORK))
    print(root.relative_to(HERE.parents[2]), flush=True)
    for case, crate in [('debug', DEBUG), ('before', DISPLAY), ('display', DISPLAY)]:
        build(root / case, crate, case == 'display')
