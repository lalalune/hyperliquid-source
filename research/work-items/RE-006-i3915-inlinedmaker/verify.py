"""RE-006 #3915. Rebuild, replay and validate the inlined orderbook step offline."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone
import elftools

from bounds import field_differences, bound_tables, code_rows, data_links, describe, dynamic, roots, summarize
from controls import Stress, test_edits, field_edits
from charge import verify_join
from codegen import RUST, BUILD, SOURCE, build, digest
from replay import HERE, ROOT, SHA, PATHS, Replay, cases, x


def trace_map(records):
    return [[hex(k), n] for k, n in sorted(records.items())]


def replay_all(img, directory):
    fdes, tables = bound_tables(img)
    fixtures = list(cases())
    batch = ''.join(f.line() + '\n' for f in fixtures).encode()
    exe = directory / 'model'
    subprocess.run(RUST + ['-O', '--cfg', 'replay', SOURCE, '-o', str(exe)], cwd=ROOT, check=True)
    reference = subprocess.run([str(exe)], input=batch, capture_output=True, check=True).stdout
    lines = reference.decode().splitlines()
    assert len(lines) == len(fixtures) == 601
    summary = Counter('unwind' if line.startswith('panic ') else
                      'no-fill' if line.split(' ')[0].endswith(':-') else
                      'fill' for line in lines)
    assert summary == Counter(unwind=101, fill=298, **{'no-fill': 202})
    print('reference', len(fixtures), dict(summary), digest(reference))
    listing = ['address\tfile_offset\tbytes\toperation\toperands\tprimary\tsynthetic']
    paths, helpers = [], {0x469b990}
    for idx in range(len(PATHS)):
        machine = Replay(img, idx, tables)
        visits = defaultdict(list)
        observed = []
        exceptions = Counter()
        for i, (f, expected) in enumerate(zip(fixtures, lines)):
            result = machine.trial(f)
            assert result == expected, (idx, i, f, result, expected)
            if machine.exception:
                exceptions[machine.exception] += 1
            observed.append(result)
            if idx == 0:
                for a in machine.hit:
                    visits[a].append(i)
        output = ('\n'.join(observed) + '\n').encode()
        assert output == reference
        assert len(machine.pads) == 11 and sum(machine.pads.values()) == 101
        stress = Stress(img, idx, tables)
        controls = stress.verify()
        assert len(controls) == (34 if idx == 0 else 36)
        print(hex(machine.entry), 'joined cases', len(observed), 'machine steps', machine.steps,
              'LSDA transfers', sum(machine.pads.values()), 'synthetic', len(controls))
        item = dict(root=roots(img, idx), traces_sha256=digest(output), cases=len(fixtures),
                    steps=machine.steps, exceptions=dict(exceptions), controls=controls,
                    destructor_entries=trace_map(machine.destructors),
                    memcpy_lengths=sorted(machine.copies.items()),
                    unwinds=[[hex(a), hex(b), n] for (a, b), n in sorted(machine.pads.items())])
        all_rows = []
        for leg, label in enumerate(('step', 'constructor')):
            rows = code_rows(img, PATHS[idx][leg])
            body, destinations = summarize(img, rows, idx, leg, fdes, tables, machine, stress)
            helpers.update(destinations)
            item[label] = body
            all_rows.extend(rows)
            if idx == 0:
                for row in rows:
                    a = row.address
                    listing.append('\t'.join((hex(a), hex(img.offset(a)), row.bytes.hex(),
                                              row.mnemonic, row.op_str, str(machine.rows[a]),
                                              str(stress.rows[a]))))
        if idx == 0:
            edits = test_edits(img, tables, all_rows, fixtures, lines, visits)
            item['mutations'] = edits
            print('invert each central condition', dict(Counter(e[-1] for e in edits)))
            assert len(edits) == 41 and all(e[-1] not in ('unchanged', 'unvisited') for e in edits)
            altered = field_edits(img, tables, all_rows, fixtures, lines, visits)
            item['field_mutations'] = altered
            print('corrupt active fields', len(altered), 'detected')
        paths.append(item)
    return ('\n'.join(listing) + '\n').encode(), dict(inputs_sha256=digest(batch), reference_sha256=digest(reference),
                counts=dict(summary), paths=paths, joined=verify_join(img,tables,exe),
                helpers=[describe(img, a) for a in sorted(helpers)])


def verify(write=False):
    assert __debug__, 'run with assertions'
    img = x.load_image(expected=SHA)
    version = subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).splitlines()
    print('RE-006 #3915 node 115', SHA)
    print('python', sys.version.split()[0], 'capstone', capstone.__version__, 'pyelftools',
          elftools.__version__)
    print(version[0], version[-1])
    print(' '.join(BUILD + [SOURCE, '--out-dir', '<temporary-directory>']))
    data = dict(sha256=SHA, rustc=version, data=data_links(img), slots=dynamic(img))
    data['timed_differences'] = field_differences(img)
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        listing, report = replay_all(img, directory)
        data.update(report)
        data['listing_sha256'] = digest(listing)
        table = HERE / 'instructions.tsv'
        if write:
            table.write_bytes(listing)
        assert table.read_bytes() == listing
        print('instructions.tsv', digest(listing))
        data['emission'] = build(img, directory)
    encoded = (json.dumps(data, indent=1, sort_keys=True) + '\n').encode()
    path = HERE / 'records.json'
    if write:
        path.write_bytes(encoded)
    assert path.read_bytes() == encoded, 'evidence changed'
    print('records.json', digest(encoded))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true', help='regenerate records')
    verify(parser.parse_args().write)
