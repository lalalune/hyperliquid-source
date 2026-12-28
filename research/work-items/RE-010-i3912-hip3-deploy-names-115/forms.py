"""#3912. Check perpDeploy identifiers through the signed body reader and writers."""
from collections import Counter
import csv
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
F = runpy.run_path(str(HERE.parent / 'RE-010-i3912-spot-profile-keys-115/forms.py'))
W, X, text, keys = (F[k] for k in ('W', 'X', 'text', 'keys'))
SHA = F['cv']['SHA']
NAMES = runpy.run_path(str(HERE / "verify.py"))["NAMES"]


def records():
    with (HERE.parent / 'RE-005-node115-perp-wire/records.tsv').open() as f:
        rows = {}
        for row in csv.DictReader(f, delimiter='\t'):
            if row['case'] == '1':
                rows.setdefault(int(row['selector']), row)
    W.need(set(rows) == set(range(18)), 'examples')
    return rows


def margin_cases():
    prefix = b'\x82\xa4type'+text('perpDeploy')
    rows = records()
    yield bytes.fromhex(rows[6]['named'])
    values = [b'\0', b'\1', b'\xff', b'\xc0', b'\xc2', b'\xa11']
    for j in range(8):
        width = 1 << (j % 4)
        for n in (0, 1, 2**32-1, 2**32, 2**(8*width)-1):
            if n < 2**(8*width):
                values.append(bytes([0xcc+j])+n.to_bytes(width, 'big'))
    for n in values:
        for i in (0, 1):
            body = bytes.fromhex(rows[i]['named'])
            old = text('marginTableId')+b'\1'
            W.need(body.count(old) == 1, 'table field')
            yield body.replace(old, text('marginTableId')+n)
        for head in (b'\x81', b'\x91\x92'):
            yield prefix+text(NAMES[6])+head+text('A')+n
    for payload in ('80', '90', '82a14201a14102', '82a14101a14102', '9292a1410192a14102',
                    '9292a1420192a14102', '9191a141', '9193a1410102', '9192c4014101',
                    '81c4014101', '810001', '91920101', '9192a1ff01', '9192a001',
                    '9192d9014101', '8100c0', '9192a14101c0', '91c0', '9192a141'):
        yield prefix+text(NAMES[6])+bytes.fromhex(payload)


def main():
    image = X.load_image(expected=SHA)
    print(SHA, flush=True)
    prefix = b'\x82\xa4type'+text('perpDeploy')
    results = {}
    lines = ['input\ttag\twritten\tnamed']
    for i, row in sorted(records().items()):
        name = NAMES[i]
        start = prefix+text(name)
        compact, named = (bytes.fromhex(row[k]) for k in ('compact', 'named'))
        if i == 6:
            # The writer fixture starts with id zero. Keep the rejected fixture
            # below, and use id one for the positive identifier checks.
            W.need(compact == named and named.endswith(b'\0'), 'margin example')
            compact = named = named[:-1]+b'\1'
        counts = Counter()
        for form in (compact, named):
            W.need(form.startswith(start), name)
            for key in keys(i, name, len(NAMES)):
                data = prefix+key+form[len(start):]
                if data in results:
                    continue
                tag, raw, verbose = W.run(image, data)
                W.need(tag in (0xc0, 0x1a2), 'status')
                if tag == 0x1a2:
                    W.need((raw, verbose) == (b'\0'+compact, named), name+' '+key.hex())
                else:
                    W.need(key != text(name), 'canonical '+name)
                results[data] = tag
                counts[hex(tag)] += 1
                lines.append('\t'.join((data.hex(), hex(tag), raw.hex() or '-', verbose.hex() or '-')))
        print(i, name, dict(counts), flush=True)
    for data in margin_cases():
        if data in results:
            continue
        tag, raw, verbose = W.run(image, data)
        W.need(tag in (0xc0, 0x1a2), 'margin status')
        results[data] = tag
        lines.append('\t'.join((data.hex(), hex(tag), raw.hex() or '-', verbose.hex() or '-')))
    output = '\n'.join(lines)+'\n'
    path = HERE / 'forms.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_text(output)
    W.need(path.read_text() == output, 'forms changed')
    print(len(results), Counter(map(hex, results.values())))


if __name__ == '__main__':
    main()
