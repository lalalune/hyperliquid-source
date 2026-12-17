"""Rebuild with the same-sized but distinct IPv6 option key and test metadata controls."""
from copy import deepcopy
from pathlib import Path
import shutil
import tempfile

import verify as v


def reject(source, reason):
    try:
        v.validate(source)
    except ValueError as exc:
        v.check(str(exc) == reason, str(exc))
        print('Rejected', reason)
        return
    raise AssertionError('unexpected qualification')


def main():
    with tempfile.TemporaryDirectory() as td:
        target = Path(td) / 'target'
        harness = Path(td) / 'harness'
        shutil.copytree(v.HERE / 'harness', harness, ignore=shutil.ignore_patterns('target'))
        clean = v.build(harness, target)
        v.validate(clean)
        changed = deepcopy(clean)
        changed[2][4] = 'split_drop'
        reject(changed, 'bijection')
        changed = deepcopy(clean)
        changed[3][clean[2][1]] = '00' * 16
        reject(changed, 'constant')
        reject((*clean[:-1], clean[-1][:-2]), 'LSDA')
        path = harness / 'src/main.rs'
        text = path.read_text()
        path.write_text(text.replace('use std::net::IpAddr;', 'type IpAddr = Option<std::net::Ipv6Addr>;'))
        other = v.build(harness, target)
        v.check(len(other[0]) == len(clean[0]) and other[1] == clean[1], 'layout drift')
        diff = [i for i, x in enumerate(clean[0]) if x != other[0][i]]
        print('Option<Ipv6Addr>', len(other[0]), 'B, raw differences', diff)
        print('Compiler control vectors', clean[3], other[3])
        v.check(other[3] != clean[3], 'same control vector')
        reject(other, 'difference outside relocations')


if __name__ == '__main__':
    main()
