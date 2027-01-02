"""Static rayleaf42 replay. Run from repository root without Python bytecode caches."""
import argparse
from collections import Counter
from common import (ALL, CONFIG, CREATE, HERE, DIGEST, PREFIX, SHORT, Path, base_inputs,
                    canonical, dests, digest_target, field_map, json, method, one, place,
                    reference, require, sha, u, unpack_frame)
from anchors import audit
from blind import View
from plan import pilot
from byte_progress import compare

PILOT = '8cebcaca4cfd242852bb329547806de70b474429cdaa900bd2925aad0f7a195b'
OBJECTS = 'f68b0176be01abc39dae622ffc873d22b5e4840bdcf5fdc395c4440afd615014'


def alternatives(view, anchors):
    def hits(*tags):
        return {int(x,16) for t in tags for x in anchors['candidates'][t]['complete_shapes']}

    def got(targets):
        names = set(map(hex, targets))
        return {k for k, val in view.image.slots.items() if view.in_section('.got',k,8) and val in names}

    # Include wrong-width direct substitutes, all aliases of a matching
    # primitive constructor, and every writer for these scalar families.
    ctors = got(hits('thin'))
    writers = got(hits('real','wide','packed_time','fixed20','byte','word','digest'))
    direct = hits('lists/root_1/plain','lists/root_6/plain','lists/root_4/plain','small/root_0/plain',
                  'maps/reserve/plain','maps/shorter/plain')
    return {a: sorted(direct if a in SHORT else ctors if a in CREATE else writers) for a in ALL}


def controls(a, fields, code, body, truth, rel, target, candidates, records):
    require(target in candidates and len(candidates) > 1, 'missing candidate')
    k, _, _ = one(fields, 'field')
    losers = {}
    for other in candidates:
        if other == target:
            continue
        trial = place(a, code, fields, {k: other})
        wrong = compare(trial, truth, [])
        require(not wrong['relocation_qualified'] and compare(trial,truth,rel)['relocation_qualified'],
                ('missed wrong placement',hex(a),hex(other)))
        losers[hex(other)] = wrong['raw_equal_bytes']
    for bit in range(8*len(body)):
        alt = bytearray(body)
        alt[bit//8] ^= 1 << (bit%8)
        hidden = k <= bit//8 < k+4
        result = compare(alt,truth,[])
        require(not result['relocation_qualified'] and result['raw_equal_bytes'] == len(code)-1 and
                compare(alt,truth,rel)['relocation_qualified'] == hidden, 'missed opcode or field flip')
    for predicted, observed in records:
        for j in range(len(predicted)):
            alt = bytearray(predicted)
            alt[j] ^= 1
            require(not compare(alt,observed,[])['relocation_qualified'], 'missed unwind flip')
    return dict(alternative_raw_equal_bytes=losers, text_bits=8*len(body), former_mask_bits=32,
                unwind_low_bits=sum(len(x) for x, _ in records))


def compare_all(predictions, options):
    original = json.loads((HERE/'previous.json').read_bytes())
    require(set(original) == set(predictions) == set(CONFIG), 'scope')
    image = u.Image(digest_target(),u.TARGET_NAMES)
    data = bytearray()
    inputs = base_inputs()
    results, negatives, totals, replay = [], {}, Counter(), []
    for a in ALL:
        h = hex(a)
        row, pred = original[h]['row'], predictions[h]
        code, fields = inputs[a]
        k, kind, add = one(fields, 'compiler field')
        linked = bytes.fromhex(pred['code'])
        actual = image.body(a,len(code))
        n = len(code)
        require(row['target'] == 'node115' and row['component'] == 'abci' and 'dependency' not in row and
                row['source'] == CONFIG[h]['source'] and row['start'] == a and
                row['end'] == a+n == image.fdes[a]['end'] and row['target_body_sha256'] == sha(actual),
                ('prior',h))
        rel = reference(row['relocations'])
        require([(r['offset'],r['kind'],r['addend']) for r in rel] == fields, 'former field')
        before, after = compare(code, actual, rel), compare(linked,actual,[])
        require(before['relocation_qualified'] and not before['raw_equal'] and after['raw_equal'] and
                after['relocation_bytes'] == 0, ('raw comparison',h))
        target = int(pred['destination'],16)
        observed = dests(actual,a,[k])[k]
        require(observed == target and field_map(actual,a) == {k:(target,a,'jmp')}, ('jump',h))
        fr = image.frame(a)
        unwind = pred['unwind']
        expected_frame = bytes.fromhex(unwind['record'])
        expected_header = bytes.fromhex(unwind['entry'])
        actual_frame = image._record_bytes(fr['fde'])
        i = image._offset('.eh_frame_hdr', int(unwind['index'],16))
        actual_header = image.data[i:i+8]
        compiler_frame = unpack_frame(method(a)['frame'])
        status = u.cause(compiler_frame,fr)
        require(status in ('equal','padding') and fr['lsda'] is fr['lsda_va'] is None and
                hex(fr['fde']) == unwind['fde'] and hex(fr['cie_va']) == unwind['cie'] and
                expected_frame == actual_frame and expected_header == actual_header, ('CFI',h))
        pairs = [(expected_frame,actual_frame),(expected_header,actual_header)]
        rejected = controls(a, fields, code, linked, actual, rel, target, options[a], pairs)
        negatives[h] = rejected
        replay.append(f"{h} {pred['model']} {hex(target)} {hex(observed)} {n} {n} FDE 1 header 1")
        field = dict(offset=k, kind=kind, addend=add, symbol=pred['symbol'], predicted=target,
                     observed=observed, encoded=linked[k:k+4].hex(), former_mask=True,
                     resolved=image.slots[target] if kind == 9 else hex(target))
        item = dict(id=row['id'], component=row['component'], start=a, end=a+n, length=n,
                    source_offset=len(data), source_body_sha256=sha(linked), target_body_sha256=sha(actual),
                    relocations=[], comparison=after, previous=before, fields=[field],
                    unwind=dict(**unwind, length=len(actual_frame), lsda_length=0, compiler=status))
        results.append(item)
        data.extend(linked)
        totals.update(windows=1, before=before['raw_equal_bytes'], after=after['raw_equal_bytes'],
                      former_masks=len(rel), fields=1, fdes=len(actual_frame), headers=len(actual_header))
        print(h, 'raw', before['raw_equal_bytes'], '->', n, 'field', k, kind, add, 'to',
              hex(target), 'resolved', field['resolved'], 'CFI', status)
    require(dict(totals) == dict(windows=20,before=36,after=116,former_masks=20,fields=20,fdes=400,headers=160),
            'totals')
    replay.append(f'pilot {PILOT} {len(data)} {len(results)} {len(results)}')
    require((HERE/'pilot.log').read_bytes() == ('\n'.join(replay)+'\n').encode(), 'pilot comparison')
    tests = {k:sum(v[k] for v in negatives.values()) for k in ('text_bits','former_mask_bits','unwind_low_bits')}
    tests['wrong_placements'] = sum(len(v['alternative_raw_equal_bytes']) for v in negatives.values())
    print('PASS comparisons', dict(totals))
    print('PASS rejection controls', tests)
    doc = dict(target_sha256=DIGEST, pilot_sha256=PILOT, compiler_sha256=OBJECTS,
               previous_sha256=sha((HERE/'previous.json').read_bytes()), placed_sha256=sha(data),
               totals=totals, records=results)
    return original, doc, bytes(data), dict(totals=tests, records=negatives)


def propose(path, previous, doc, files):
    windows = []
    for rec in doc['records']:
        old = previous[hex(rec['start'])]['row']
        require(old['target_body_sha256'] == rec['source_body_sha256'], 'proposal digest')
        source = dict(path=PREFIX+'placed.bin', encoding='binary', offset=rec['source_offset'],
                      length=rec['length'], body_sha256=rec['source_body_sha256'])
        row = dict(old, source=source, prior_candidate=old, evidence=PREFIX+'comparison.json',
                   source_kind='Independent Rust 1.95.0 section placed from disjoint receiver evidence',
                   boundary_basis='Complete Linux #115 FDE and Rust STT_FUNC. All 20 methods withheld. '
                                  'Compiler CFI after placement and .eh_frame_hdr row agree.')
        del row['relocations']
        windows.append(row)
    pins = {PREFIX+n:sha(b) for n,b in files.items()}
    for n in ('previous.json','inputs.json','objects.json','pilot.json','slots.tsv','nested.tsv'):
        pins[PREFIX+n] = sha((HERE/n).read_bytes())
    data = canonical(dict(windows=windows, data_windows=[], evidence_sha256=pins))
    path.write_bytes(data)
    print('PASS proposal',len(windows),sha(data))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--export', type=Path, help='emit replay outputs to scratch')
    parser.add_argument('--propose', type=Path, help='emit candidate sidecar to scratch')
    args = parser.parse_args()
    require(sha((HERE/'objects.json').read_bytes()) == OBJECTS, 'compiler evidence')
    previous_run = None
    for fill in (0, 0xcc):
        view = View(base_inputs(),fill)
        raw = pilot(view)
        require(sha(raw) == PILOT and raw == (HERE/'pilot.json').read_bytes(), 'pre-reveal pilot')
        forecast = json.loads(raw)
        evidence = audit(view, forecast)
        options = alternatives(view, json.loads(evidence))
        del view
        require(previous_run is None or (raw,evidence,options) == previous_run, 'unstable erasure')
        previous_run = (raw,evidence,options)
        print('PASS all 20 withheld',hex(fill),'pilot',PILOT,'disjoint checks',sha(evidence))
    for line in (HERE/'INPUTS.sha256').read_text().splitlines():
        digest, name = line.split('  ',1)
        require(sha(Path(name).read_bytes()) == digest, name)
    print('PASS external sources',sha((HERE/'INPUTS.sha256').read_bytes()))
    original, doc, data, tests = compare_all(forecast['predictions'],options)
    files = {'anchors.json': evidence, 'comparison.json': canonical(doc),
             'controls.json': canonical(tests), 'placed.bin': data}
    if args.export:
        args.export.mkdir(parents=True,exist_ok=True)
    for name, blob in files.items():
        if args.export:
            (args.export/name).write_bytes(blob)
        else:
            require((HERE/name).read_bytes() == blob, name+' differs')
        print('EXPORT' if args.export else 'PASS',name,sha(blob))
    if args.propose:
        propose(args.propose,original,doc,files)


if __name__ == '__main__':
    main()
