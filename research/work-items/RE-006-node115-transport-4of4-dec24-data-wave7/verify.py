#!/usr/bin/env python3
"""Data named by transport functions of node #115, wave 7: verify.py [--self-test] [--rebuild] [--write]

The checker is data.py of RE-006-node115-transport-4of4-dec24-data-wave1, with imported.py of
RE-009-node115-storage-4of4-dec24-data-wave3 and the source paths of data wave 2.
"""
import importlib.util
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
WI = HERE.parent
sys.path.insert(0, str(WI / 'RE-009-node115-storage-4of4-dec24-data-wave3'))
import imported  # noqa: E402

data = imported.data
closure, ROOT = data.closure, data.closure.ROOT
spec = importlib.util.spec_from_file_location('data_wave2', WI / 'RE-006-node115-transport-4of4-dec24-data-wave2/verify.py')
wave2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wave2)

ID = 'node115-transport-4of4-data-wave7'
SHARD = 'research/data-windows/fp-transport-4of4-dec24-data-wave7.json'


def alert(out, env):
    """The alert harness of the unwind closure, with the vendored crates under the folder that #115 names."""
    folder = WI / 'RE-002-node115-config-median-user-state-readers/harness'
    env = dict(env, RUSTFLAGS='-Csymbol-mangling-version=v0 ' + wave2.remap(folder))
    return [closure.cargo(folder, out, env, '-p', 'config_probe', '--features', 'alert')]


def semaphore(out, env):
    """local_semaphore() of src/net-utils/src/ip_semaphore.rs in a crate of its own. In the whole module it calls its
    B-tree insertion, which #115 has inline."""
    root = out / 'probe'
    shutil.copytree(HERE / 'harness/local-semaphore', root)
    (root / 'Cargo.toml').write_text((root / 'Cargo.toml').read_text().replace('@ROOT@', str(ROOT)))
    text = (ROOT / 'src/net-utils/src/ip_semaphore.rs').read_text()
    start = text.index('#[inline(never)]\npub(crate) fn local_semaphore<')
    (root / 'src/window.rs').write_text(text[start:text.index('\n}\n', start) + 3])
    return [closure.cargo(root, out / 'target', dict(env, RUSTFLAGS='-Csave-temps'))]


def native(build):
    """The build without its LLVM bitcode files, which are named like objects."""
    def make(out, env):
        folders = build(out, env)
        for path in {p for f in folders for p in sorted(Path(f).rglob('*.o'))}:
            if path.read_bytes()[:4] != b'\x7fELF':
                path.unlink()
        return folders
    return make


HARNESSES = {'alert': (native(alert), '.*', (0x4761d30, 0x4761430)),
             'local-semaphore': (native(semaphore), 'ip_admission', (0x476fb90,))}


def dependency(row):
    """Panic Locations of rmp-serde and serde_core; the text of the map has no tag."""
    return 'vendored-crates' if row['kind'] == 'pointers' else None


if __name__ == '__main__':
    sys.exit(data.main(HERE, 'verify', 'transport', SHARD, ID, HARNESSES, dependency))
