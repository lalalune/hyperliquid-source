"""Bind the numeric comparison to the active linked feature and exercise historical replays."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import tomllib

from staging_source import AFTER, BEFORE, FILES, HERE, PUBLISH, original, restore_staging
from trace import TARGET, check


def digest(content):
    return sha256(content).hexdigest()


def package(path):
    with Path(path).open('rb') as f:
        return tomllib.load(f)


def test_inputs():
    check(digest(Path('artifacts/node/115/hl-node').read_bytes()) == TARGET, 'wrong target')
    check(BEFORE.keys() == AFTER.keys() and len(AFTER) == 7, 'source list')
    for file, value in AFTER.items():
        check(digest(Path(file).read_bytes()) == value, 'stale source ' + file)
    print('PASS Linux node 115', TARGET, 'and seven source inputs')
    manifest = package('src/node115-db/Cargo.toml')
    dep = manifest['dependencies']['rand']
    check(dep == {'version': '=0.8.5', 'optional': True}, 'rand dependency')
    check(manifest['features']['staging-rng'] == ['dep:rand'], 'DB feature')
    node = package('src/hl-node/Cargo.toml')
    check('staging-rng' in node['dependencies']['node115-db']['features'], 'node integration')
    for folder in ('src/node115-db', 'src/hl-node'):
        lock = package(folder + '/Cargo.lock')['package']
        db, = [p for p in lock if p['name'] == 'node115-db']
        rand, = [p for p in lock if p['name'] == 'rand' and p['version'] == '0.8.5']
        check('rand' in db['dependencies'] and 'source' not in rand, 'offline local dependency')
        m = package(folder + '/Cargo.toml')
        check(m['patch']['crates-io']['rand']['path'] == '../net-utils/vendor/rand-0.8.5', 'patch')
    print('PASS node and standalone locks, rand 0.8.5 and enabled staging-rng')
    parent = HERE.parent / 'RE-009-i3910-numeric37'
    report = json.loads((parent / 'comparison.json').read_bytes())
    name, = [row for row in report['records'] if row['start'] == 0x1501360]
    check(name['end'] == 0x15016f0 and not name['relocations'], 'generator interval')
    b = (parent / 'placed.bin').read_bytes()
    placed = b[name['source_offset']:name['source_offset'] + 912]
    check(digest(placed) == name['target_body_sha256'] and len(placed) == 912, 'generator image')
    print('PASS generator 0x1501360, 912 bytes', digest(placed))


def rejected(callback):
    try:
        callback()
    except ValueError:
        return
    raise ValueError('missing rejection')


def projections():
    for key in FILES:
        image = Path(key).read_bytes()
        old = original(key, image)
        check(digest(old) == BEFORE[key] and original(key, old) == old, 'changed projection')
        rejected(lambda: original(key, image + b'\n'))
        print('PASS historical', digest(old), key)
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        link = root / PUBLISH
        link.parent.mkdir(parents=True)
        link.symlink_to(Path(PUBLISH).resolve())
        rejected(lambda: restore_staging(root))
        check(digest(link.read_bytes()) == AFTER[PUBLISH], 'shared source modified')
    print('PASS rejected three altered inputs and a symlink')


if __name__ == '__main__':
    test_inputs()
    projections()
