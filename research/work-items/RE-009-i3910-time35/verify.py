"""Replay the two forecasts first, then open #115 and the old candidate chain."""
import argparse
import csv
import json
from pathlib import Path
import struct

from clock_model import (DIGEST, HERE, HOLD, ROOT, ROOTS, WORK, Image, cleared, only,
                         operand, require, sha, uc, word)
from predict import predict, write_field
from byte_progress import compare

PACKET = 'research/work-items/RE-009-i3910-time35'
OLD = {
    'timespec': ('dep-rust-std', 'node115-std-5c842e0',
                 '0a959d5e604cb29d66253660c50d91bc480675ac5272f608d2ede2ec8ddb8bea'),
    'utc': ('dep-vendored-crates-01', 'node115-thinlto-1629690',
            '7234a1911e5a263d57485eb395f771d93bdcd6a6870bb64081a6932863f98233'),
}


def read(j):
    return json.loads(j.read_bytes())


def old_window(role, start, size, target, source):
    shard, key, digest = OLD[role]
    current = only((r for r in read(ROOT/f'research/byte-windows/{shard}.json')['windows']
                    if r['id'] == key), 'existing candidate')
    row = current
    while sha(json.dumps(row, sort_keys=True, separators=(',',':')).encode()) != digest:
        require('prior_candidate' in row, 'original candidate changed')
        row = row['prior_candidate']
    require((row['start'],row['end'],row['target']) == (start,start+size,'node115'), 'prior extent')
    require(row['target_body_sha256'] == sha(target), 'prior #115 identity')
    trace = []
    item = row
    while item:
        spec = item['source']
        off = spec['offset']
        require(spec['encoding']=='binary' and spec.get('length',size)==size, 'prior material')
        body = (ROOT/spec['path']).read_bytes()[off:off+size]
        require(sha(body)==spec['body_sha256'], 'prior source hash')
        j = item['relocations']
        fields = read(ROOT/j['path'])
        for k in j['pointer']:
            fields = fields[k]
        comparison = compare(body, target, fields)
        require(comparison['relocation_qualified'], 'prior qualified comparison')
        require(cleared(body,[f['offset'] for f in source['fields']])==bytes.fromhex(source['raw']),
                'different compiler section')
        trace.append(dict(path=spec['path'], mask_bytes=comparison['relocation_bytes'],
                          raw_equal=comparison['raw_equal_bytes'], fields=len(fields)))
        if 'prior_candidate' not in item:
            require(body == bytes.fromhex(source['raw']), 'first compiler body')
        item = item.get('prior_candidate')
    return current, row, trace


def propose(row, role, offset, body):
    updated = {k:v for k,v in row.items() if k not in ('relocations','prior_candidate')}
    updated.update(source=dict(path=PACKET+'/placed.bin', encoding='binary', offset=offset,
                               length=len(body), body_sha256=sha(body)),
                   evidence=PACKET+'/records.json',
                   source_kind=('Rust 1.95.0 std and core ThinLTO' if role=='timespec' else
                                'Chrono 0.4.41 and Rust 1.95.0 ThinLTO')+' compiler section placed with both clock bodies withheld',
                   boundary_basis='Complete Linux #115 FDE and ET_REL function. All operands predicted from disjoint helpers, compiler data order, dynamic symbols and pointer records. Zero residual masks.',
                   prior_candidate=row)
    return updated


def callers(image):
    grouped = {name:[] for name in ROOTS}
    owners = {hex(a):r for r,(a,n) in ROOTS.items()}
    with (WORK/'RE-009-i3910-storage-integration/edges.tsv').open() as handle:
        for r in csv.DictReader(handle,delimiter='\t'):
            if r['lane']!='storage' or r['target'] not in owners:
                continue
            pc, f, source = (int(r[k],16) for k in ('pc','field','start'))
            require(source<=pc<f and f+4<=image.elf.fdes[source]['end'], 'caller extent')
            require(not any(lo<=pc<hi for lo,hi in HOLD), 'caller inside subject')
            dst = f+4+word(image.read('.text',f,4),0)
            require(hex(dst)==r['address'] and r['instruction']=='call', 'caller displacement')
            if r['mode']=='branch':
                require(image.read('.text',pc,f-pc)==b'\xe8', 'call opcode')
                final = dst
            else:
                require(r['mode']=='rip' and image.read('.text',pc,f-pc)==b'\xff\x15'
                        and image.contains('.got',dst,8), 'call via GOT')
                final = image.pointer[dst]
            require(hex(final)==r['target'], 'call target')
            grouped[owners[r['target']]].append([hex(source),hex(f),hex(dst)])
    require({k:len(v) for k,v in grouped.items()} == {'timespec':15,'utc':5}, 'scope')
    return grouped


def rejects(tested, reference):
    if len(tested)!=len(reference):
        return True
    return not compare(tested,reference,[])['raw_equal']


def controls(body, model, w, details):
    bad_words = 0
    for f in model['fields']:
        k = f['offset']
        for delta in (-1, 1):
            x = bytearray(body)
            struct.pack_into('<i',x,k,word(body,k)+delta)
            require(rejects(x,body), 'accepted shifted reference')
            bad_words += 1
    for idx in range(len(body)):
        x = bytearray(body)
        x[idx] ^= 1
        require(rejects(x,body), 'accepted one-byte edit')
    require(rejects(body[:-1],body) and rejects(body[1:]+body[:1],body), 'bad extent')
    tests = dict(shifted_fields=bad_words, flipped_bytes=len(body), truncation=1, shifted_body=1)
    if w['role']=='utc':
        # The .38 helper has a unique equal-shape hit in another region.
        # Its valid table does not precede the two utc.rs locations.
        slot = int(details['code']['control']['table'],16)
        f = only((x for x in model['fields'] if x['role']=='system_table'),'time error table')
        wrong = bytearray(cleared(body,[f['offset']]))
        write_field(wrong, int(w['start'],16), f, slot)
        require(rejects(wrong, body), 'accepted other formatter table')
        different = [i for i,(a,b) in enumerate(zip(wrong,body,strict=True)) if a!=b]
        tests['wrong_clock_table'] = dict(sha256=sha(wrong), differences=different)
        require(sha(wrong)=='fbe0e8fc614c4e5c7666fca433bf9d8d4a635f017e7093b70ea2bacae5a0c577',
                'initial formatter negative')
    return tests


def validate_saved(builds, compact):
    for v in ('38','41'):
        c = builds[v]
        require(sha((HERE/f'chrono{v}.lock').read_bytes()) == c['lock_sha256'], 'build graph')
        for role in (*ROOTS,'debug'):
            obj = c['code'][role]
            link = c['link']['roots'][role]
            start = int(c['link']['code'][role],16)
            raw = bytes.fromhex(link['body'])
            require(cleared(raw,[x['offset'] for x in obj['fields']]) == bytes.fromhex(obj['raw']),
                    'captured link body')
            for field,item in zip(obj['fields'],link['fields'],strict=True):
                dest = operand(raw,start,field)
                require((field['offset'],field['role'],hex(dest)) ==
                        (item['offset'],item['role'],item['operand']), 'captured link field')
                if field['kind']==2:
                    require(c['link']['data'][field['role']]==hex(dest),'captured data address')
                if field['kind']==4 and field['role'] in c['code']:
                    require(c['link']['code'][field['role']]==hex(dest),'captured direct callee')
        require(compact[v]['bodies'] == {k:x['hash'] for k,x in c['code'].items()}, 'compact code')
        raw=bytes.fromhex(c['link']['roots']['utc']['frame']['cfa_hex'])
        require(raw+bytes(4)==bytes.fromhex(compact[v]['utc']['cfa_hex']), 'compact padding')
        require(compact[v]['extra_nops']==4, 'compact control count')


def execute():
    # No prior linked operands, registry rows, original text, or comparison
    # records enter predict(). Repeat placement with two independent fills.
    predicted, details = predict()
    print('Predicted with 00 and cc fills',len(predicted),sha(predicted))
    original = (ROOT/uc.TARGET).read_bytes()
    require(sha(original) == DIGEST, '#115 identity')
    image = Image(original)
    edges = callers(image)
    compiler = read(HERE/'compiler.json')
    validate_saved(compiler['builds'],read(HERE/'compact.json'))
    proposal, report = [], []
    lines = ['clock\tpc\toffset\tELF kind\trole\tbinding\toperand\tresolved target']
    for w in details['windows']:
        role = w['role']
        a,n = ROOTS[role]
        pos = w['source_offset']
        source = compiler['builds']['41']['code'][role]
        body = predicted[pos:pos+n]
        target = image.read('.text',a,n)
        current, old, history = old_window(role,a,n,target,source)
        final = compare(body,target,[])
        require(final['raw_equal'] and final['relocation_bytes']==0, role+' unequal')
        require(w['frame_matches'] and w['frame']==compiler['builds']['38']['link']['roots'][role]['frame'],
                role+' linked unwind')
        for f, r in zip(w['fields'], source['fields'],strict=True):
            require(int(f['operand'],16) == operand(target,a,r), 'actual operand')
            lines.append('\t'.join(map(str,(role,hex(a),hex(f['offset']),f['kind'],f['role'],
                                             f['via'],f['operand'],f['target']))))
        entry = propose(old, role, pos, body)
        if current != old:
            require(current == entry, 'registered clock changed')
        proposal.append(entry)
        test = controls(body,source,w,details)
        report.append(dict(role=role, id=old['id'], prior=history, comparison=final,
                           incoming=edges[role], controls=test))
        print(role, hex(a), len(edges[role]), 'Storage calls,',len(w['fields']),
              'compiler fields,', history[0]['raw_equal'],'->',n, 'bytes,',
              history[0]['mask_bytes'],'-> 0 masked')
        print('  rejected',test)
    details['replay'] = report
    return predicted, details, '\n'.join(lines)+'\n', dict(windows=proposal)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--proposal',type=Path)
    args = parser.parse_args()
    blob, records, table, replacement = execute()
    items = [(HERE/'placed.bin',blob),(HERE/'records.json',(json.dumps(records,indent=2, sort_keys=True)+'\n').encode()),
             (HERE/'fields.tsv',table.encode())]
    if args.proposal:
        items.append((args.proposal,(json.dumps(replacement,indent=2, sort_keys=True)+'\n').encode()))
    for path, expected in items:
        if args.write:
            path.write_bytes(expected)
        require(path.read_bytes()==expected, 'evidence changed '+path.name)
    print('PASS 2 FDEs, 462/462 bytes, 25/25 placed fields, 0 masks, 20 incoming Storage calls')


if __name__ == '__main__':
    main()
