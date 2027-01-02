"""Expand checksum-verified archives from the local cache only."""
import hashlib
import json
import tarfile
import tomllib
from pathlib import Path

items = Path(__file__).resolve().parent.parent
lock = items / 'RE-002-i11389-p20-sha512-engine/harness/Cargo.lock'
vendor = Path('work/sha-vendor')
vendor.mkdir(exist_ok=False)
cache = Path.home() / '.cargo/registry/cache'
for package in tomllib.loads(lock.read_text())['package']:
    if 'checksum' not in package:
        continue
    name = package['name'] + '-' + package['version']
    file = name + '.crate'
    archive = next(sorted(cache.glob('*/' + file)), Path('work') / file)
    if not archive.exists() and name == 'cpufeatures-0.2.12':
        archive = items / 'RE-002-node115-sha2-dispatch-link' / file
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == package['checksum'], name
    with tarfile.open(archive) as source:
        source.extractall(vendor, filter='data')
    checksum = dict(files={}, package=package['checksum'])
    (vendor / name / '.cargo-checksum.json').write_text(json.dumps(checksum))
