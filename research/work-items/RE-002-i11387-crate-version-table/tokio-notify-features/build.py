"""Rebuild the same signal caller with controlled changes to Tokio's features."""
from pathlib import Path
import sys
import json
import hashlib
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tokio-notify-drops'))
from replay import cleanup, jem, tcp

variants = ['signal', 'fs', 'process', 'fs+process', 'io-std', 'full']
additional = ['fs+io-std', 'process+io-std', 'fs+process+io-std']
base = {'bytes', 'default', 'io-util', 'libc', 'macros', 'mio', 'net', 'parking_lot',
        'rt', 'rt-multi-thread', 'signal', 'signal-hook-registry', 'socket2',
        'sync', 'time', 'tokio-macros'}


def build(_):
    manifest = jem.scope['root']/'Cargo.toml'
    original = manifest.read_text(encoding="utf-8")
    pin = '"net", "io-util", "rt"'
    assert original.count(pin) == 1
    for variant in (additional if sys.argv[3:] == ["additional"] else variants):
        folder = Path(sys.argv[2], variant).resolve()
        folder.mkdir(parents=True)
        features = [] if variant == 'signal' else variant.split('+')
        print('variant', variant)
        manifest.write_text(original.replace(pin, ''.join(f'"{s}", ' for s in features)+pin), encoding="utf-8")
        jem.scope['build'](folder)
        workspace = folder/'workspace'
        pkg, = [p for p in tomllib.loads((workspace/'Cargo.lock').read_text(encoding="utf-8"))['package']
                if p['name'] == 'tokio']
        assert pkg['version'] == '1.53.1'
        fp, = (workspace/'target/release/.fingerprint').glob('tokio-*/lib-tokio.json')
        extra = set(features) if variant != 'full' else {'full','fs','process','io-std'}
        assert set(json.loads(json.loads(fp.read_text(encoding="utf-8"))['features'])) == base | extra
        print('workspace lock', hashlib.sha256((workspace/'Cargo.lock').read_bytes()).hexdigest())


if __name__ == '__main__':
    jem.run = build
    cleanup.run()
