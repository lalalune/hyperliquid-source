"""Rebuild two alternative sources and check that corrupt evidence cannot qualify."""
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
        path = harness / v.FILE
        original = path.read_text()
        clean = v.build(harness, target)
        v.validate(clean)
        code, fields, names, _, lsda = clean
        reject((bytes([code[0] ^ 1]) + code[1:], *clean[1:]), 'difference outside relocations')
        reject((*clean[:-1], lsda[:-2]), 'LSDA')
        altered = deepcopy(clean)
        altered[2][18] = 'split_clock'
        reject(altered, 'not one-to-one')
        for index, reason in [(0, 'jump tables'), (2, 'Location'), (15, 'literal')]:
            altered = deepcopy(clean)
            data = altered[3]
            key = names[index]
            if index == 0:
                data[key][0], data[key][1] = data[key][1], data[key][0]
            elif index == 15:
                data[key] = '00' + data[key][2:]
            else:
                data[key][2] += 1
            reject(altered, reason)

        path.write_text(original.replace('evm_rpc_expensive_call_permit', 'evm_rpc_expensive_call_denied'))
        twin = v.build(harness, target)
        v.check(twin[:2] == clean[:2], 'expected identical text and fields')
        print('Same-length label substitution leaves compiler text unchanged')
        reject(twin, 'literal')

        start = original.index('    let permit = lu::timeout')
        end = original.index('    Ok((permit, t))', start)
        path.write_text(original[:start] + '''
    let Ok(Ok(permit)) = lu::timeout(pool.acquire_owned(), t, "evm_rpc_expensive_call_permit").await
    else { return Err(Error::Busy) };
''' + original[end:])
        other = v.build(harness, target)
        v.check(len(other[0]) == len(code) and fields == other[1], 'variant extent or fields')
        print('let-else raw difference offsets', [i for i, x in enumerate(code) if x != other[0][i]])
        reject(other, 'difference outside relocations')


if __name__ == '__main__':
    main()
