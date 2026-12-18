"""Cross-check the request address type in the existing store poll reconstructions."""
import importlib.util
from pathlib import Path
import re
import shutil
import tempfile

HERE = Path(__file__).resolve().parent


def substitute(path, name):
    # Preserve the line numbers used by the source Locations in the three probes.
    text, count = re.subn(
        r'#\[derive\(Clone, Copy, Default\)\]\npub struct ' + name + r'\(.*?\);',
        '// Request address\npub type ' + name + ' = std::net::IpAddr;',
        path.read_text(),
    )
    if count != 1:
        raise ValueError(f'expected one {name} declaration')
    text = text.replace(name + '::default()', name + '::from([0u8; 4])')
    for n in (1, 3):
        text = text.replace(f'{name}(true, [{n}; 16])', f'{name}::from([{n}u8; 16])')
    path.write_text(text)


def replay(packet, directory):
    spec = importlib.util.spec_from_file_location('probe', packet / 'verify.py')
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    harness = directory / packet.name / 'harness'
    shutil.copytree(packet / 'harness', harness, ignore=shutil.ignore_patterns('target'))
    substitute(harness / 'evm_rpc/src/evm_store.rs',
               'Extra' if packet.name.endswith('store-range') else 'Extra17')
    print(packet.name, probe.SHA, flush=True)
    source = probe.build(harness, directory / 'target')
    result = probe.validate(source)
    # The two-projection verifier concatenates its bodies in registry order.
    body = result[0] if isinstance(source, dict) else source[0]
    if body != (packet / 'bodies.bin').read_bytes():
        raise ValueError('IpAddr changed compiler text')
    print('PASS IpAddr unlinked text unchanged', len(body), flush=True)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        for suffix in ('block-at', 'projections', 'range'):
            replay(HERE.parent / ('RE-011-i3922-store-' + suffix), Path(tmp))
