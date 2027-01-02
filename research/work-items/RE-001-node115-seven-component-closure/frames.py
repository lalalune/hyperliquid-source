"""Compare interpreted CFA programs for both linked builds and all three chains."""
import json
import re
import subprocess
import sys

from hip3 import CHAINS, HERE, base


def read(path, wanted):
    data = subprocess.check_output(['readelf', '-W', '--debug-dump=frames-interp', path]).decode()
    cies, fdes = {}, {}
    for block in data.split('\n\n'):
        block = block.strip()
        if match := re.match(r'([a-f0-9]+) \w+ \w+ CIE (.*)', block):
            cies[match[1]] = [match[2]] + [' '.join(s.split()) for s in block.splitlines()[1:]]
        if match := re.match(r'\w+ \w+ \w+ FDE cie=(\w+) pc=(\w+)\.\.(\w+)', block):
            addr, end = (int(x, 16) for x in match.groups()[1:])
            if addr not in wanted:
                continue
            if not (addr not in fdes and end - addr == wanted[addr]):
                raise AssertionError()
            rows = []
            for line in block.splitlines()[1:]:
                row = line.split()
                if row[0] != 'LOC':
                    row[0] = hex(int(row[0], 16) - addr)
                rows.append(' '.join(row))
            fdes[addr] = dict(cie=cies[match[1]], length=end - addr, rows=rows)
    if not (fdes.keys() == wanted.keys()):
        raise AssertionError()
    return fdes


def built(label):
    path = base.ROOT / 'work' / ('hip3-' + label) / 'release/alt_state_decode_bin'
    addresses = {}
    for line in subprocess.check_output(['nm', '-S', '-C', path]).decode().splitlines():
        if 'Hip3Schema as ' in line and 'any_inner::<<alt_state_decode::dex::Hip3Schema ' in line:
            key = 'caller'
        elif 'Hip3Deployer as ' in line and 'deserialize_newtype_struct::<<alt_state_decode::dex::Hip3Deployer ' in line:
            key = 'helper'
        elif 'Hip3Deployer as serde_core::de::Deserialize>::deserialize::<&mut rmp_serde::' in line:
            key = 'reader'
        else:
            continue
        if not (key not in addresses):
            raise AssertionError()
        addresses[key] = tuple(int(x, 16) for x in line.split()[:2])
    if not (set(addresses) == {'caller', 'reader', 'helper'}):
        raise AssertionError()
    frames = read(path, dict(addresses.values()))
    return {name: frames[a] for name, (a, _) in addresses.items()}


if __name__ == '__main__':
    target = base.Target()
    wanted = {f: target.fde[f] - f for a, _, b, _, c in CHAINS for f in (a, b, c)}
    captured = read(base.ROOT / 'artifacts/node/115/hl-node', wanted)
    primary = built('a')
    if not (primary == built('b')):
        raise AssertionError()
    other = built('12')
    result = {}
    for (a, _, b, _, c), source in zip(CHAINS, [primary, other, primary]):
        for name, va in zip(('caller', 'reader', 'helper'), (a, b, c)):
            record = captured[va]
            equal = source[name] == record
            result[hex(va)] = dict(role=name, target=record, equal=equal, compiled=source[name])
            print(hex(va), name, record['length'], source[name]['length'], equal)
            if not (equal == (name == 'reader' or (name == 'caller' and a != 0x339a0a0))):
                raise AssertionError()
    if not (not primary['reader']['rows'] and 'rsp+8' in primary['reader']['cie'][-1]):
        raise AssertionError()
    if not (primary['reader'] != dict(primary['reader'], length=16)):
        raise AssertionError()
    doc = json.dumps(dict(target=base.SHA, frames=result), indent=2, sort_keys=True) + '\n'
    output = HERE / 'frames.json'
    if '--write' in sys.argv:
        output.write_text(doc)
    if not (output.read_text() == doc):
        raise AssertionError()
