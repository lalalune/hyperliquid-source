#!/usr/bin/env python3
"""Data named by transport functions of node #115, wave 5: verify.py [--self-test] [--rebuild] [--write]

The checker is data.py of RE-006-node115-transport-4of4-dec24-data-wave1, with imported.py of
RE-009-node115-storage-4of4-dec24-data-wave3. The harnesses are those of the unwind packets and of data wave 4.
"""
import importlib.util
from pathlib import Path
import sys

WI = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(WI / 'RE-009-node115-storage-4of4-dec24-data-wave3'))
import imported  # noqa: E402

data = imported.data
ID = 'node115-transport-4of4-data-wave5'
SHARD = 'research/data-windows/fp-transport-4of4-dec24-data-wave5.json'
PREFIX = 'RE-006-node115-transport-4of4-dec24-'
WINDOWS = {
    'unwind-wave2': {'blocking': (0x4e44fd0,)},
    'unwind-wave4': {'profiled-mutex': (0x47710e0, 0x5ab1ce0, 0x5ab20d0), 'lz4-poll': (0x4784e90,),
                     'traffic-poll': (0x4781880,), 'channel-error': (0x4775560,), 'lz4-decoder': (0x477f8c0,),
                     'shared-encode': (0x2700cc0,)},
    'unwind-wave5': {'sampler': (0x47855c0,), 'gossip-request': (0x5aac6a0,), 'getters': (0x4785a10,),
                     'alert-save': (0x4773b90,)},
    'data-wave4': {'listener-frame-poll': (0x2b788e0, 0x2b780d0), 'frame-poll': (0x5ab4390, 0x5ab3a50)}}


def builds(name):
    """name -> build function of another packet's verify.py."""
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), WI / (PREFIX + name) / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {k: v[0] if isinstance(v, tuple) else v for k, v in module.HARNESSES.items()}


def native(build):
    """The build without its LLVM bitcode files, which some packets name like objects."""
    def make(out, env):
        folders = build(out, env)
        for path in {p for f in folders for p in sorted(Path(f).rglob('*.o'))}:
            if path.read_bytes()[:4] != b'\x7fELF':
                path.unlink()
        return folders
    return make


HARNESSES = {name: (native(built[name]), '.*', starts) for packet, rows in WINDOWS.items()
             for built in (builds(packet),) for name, starts in rows.items()}


TOKIO = ('semaphore may not have more', 'asked to exit when not entered', 'closure claimed permanent', 'early eof')


def dependency(row):
    """Texts of tokio and lz4_flex, tokio's MAX_PERMITS, closures of std's Once, the empty table of a std HashMap."""
    if any(mark in row['text'] for mark in (*TOKIO, 'dest is out of bounds')) or row['address'] == 0x459b18:
        return 'vendored-crates'
    return 'rust-std' if row['names'] == ['.rodata.cst16'] or 'Once15call_once' in ' '.join(row['names']) else None


if __name__ == '__main__':
    sys.exit(data.main(HERE, 'verify', 'transport', SHARD, ID, HARNESSES, dependency))
