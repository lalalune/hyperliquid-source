#!/usr/bin/env python3
"""Offline #115 slot/descriptor/source join. MIT. Never executes the target."""
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent
WORK = ROOT / 'research/work-items'
sys.path.insert(0, str(ROOT / 'tools'))
import abci_hash_slots_115 as native
from freeze_snapshot_115 import read_va

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FIELD_PACKET = 'RE-009-node115-checkpoint-to-root-slots'
COMPACT = 'src/node115-abci/src/abci_hash/compact_exchange.rs'
NAMED = 'src/node115-abci/src/state/named_checkpoint.rs'
COMPACT_SLOTS = [12,13,15,17,23,24,25,26,27,38,46,50,55]
# These are scoped projections, not claims of a full input grammar or replay.
GROUPS = [
 ('exchange-direct-leaves',[23,24,38,46,50,55],'complete scoped subtree'),
 ('exchange-bucket-guards',[4,5,14,20,33,43],'complete scoped subtree'),
 ('exchange-limit-leaves',[12,13,17,25],'complete scoped subtree; finite binary64 subset'),
 ('exchange-times',[15,16,45],'complete scoped leaf; ordinary canonical clock subset'),
 ('exchange-quantity-subtrees',[26,27,47],'complete scoped subtree'),
 ('exchange-address-sets',[7,44],'complete scoped subtree'),
 ('auction-full-subtrees',[28,29,30],'complete scoped subtree'),
 ('funding-error-guard',[11],'complete scoped subtree'),
 ('display-name-root',[19],'complete scoped subtree'),
 ('scheduled-cancel-root',[21],'complete scoped subtree; ordinary clock subset'),
 ('hyperliquidity-root-projection',[22],'partial: keys, count and order guard'),
 ('vtg-empty-root',[32],'empty records only; populated Rust visitor separately mapped'),
 ('user-evm-state-root',[34],'complete scoped subtree; ordinary clock subset'),
 ('risk-settings-root',[37,42],'complete scoped subtree; finite binary64 subset'),
 ('staking-link-root',[40],'complete scoped subtree'),
 ('evm-remaining-root',[49],'complete scoped subtree'),
 ('hil-root',[51],'complete scoped subtree; finite binary64 subset'),
 ('oh-time-stream',[52],'partial: time stream and count; row payload excluded'),
 ('pmi-slot-compare',[54],'complete scoped subtree'),
]

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def check_rows(rows):
    if not (len(rows) == 59):
        raise AssertionError()
    if not ([r['slot'] for r in rows] == list(range(59))):
        raise AssertionError()
    if not (len({r['field'] for r in rows}) == 59):
        raise AssertionError()
    if not (rows[0]['field'] == 'locus' and len(rows[0]['locus_inputs']) == 16):
        raise AssertionError()
    if not (all(r['pointer_index'] == r['slot'] + 15 for r in rows[1:])):
        raise AssertionError()
    for r in rows[1:]:
        if not (int(r['box_field'],16) == r['checkpoint_compact_offset']):
            raise AssertionError()
    if not ([r['slot'] for r in rows if r['rust_compact_projection']] == COMPACT_SLOTS):
        raise AssertionError()

def build():
    data = native.TARGET.read_bytes()
    if not (hashlib.sha256(data).hexdigest() == SHA):
        raise AssertionError()
    inputs = {str(Path('tools') / n) for n in ['abci_hash_slots_115.py','freeze_snapshot_115.py']}
    def load(packet, name):
        p = WORK / packet / name
        inputs.add(str(p.relative_to(ROOT)))
        return json.loads(p.read_text())
    fields = load(FIELD_PACKET,'records.json')
    constructors = load('RE-002-node115-elf-root-constructors','records.json')
    shapes = load('RE-002-node115-elf-root-shapes','records.json')
    if not (constructors['target_sha256'] == shapes['target_sha256'] == SHA):
        raise AssertionError()
    by_constructor = {r['start']: r for r in constructors['records']}
    by_visitor = {r['start']: r for r in shapes['records']}
    field_rows = {r['index']:r for r in fields if r['scope']=='exchange'}
    locus = [r for r in fields if r['scope']=='locus' and r['index']<16]
    projections = {}
    for suffix, slots, scope in GROUPS:
        packet = 'RE-009-node115-rmp-' + suffix
        path = WORK / packet
        inputs.add(str((path/'README.md').relative_to(ROOT)))
        if not ((path/'README.md').is_file()):
            raise AssertionError()
        code = sorted(str(p.relative_to(ROOT)) for p in path.glob('compare*.py'))
        if not (code):
            raise AssertionError(packet)
        inputs.update(code)
        for slot in slots:
            if not (slot not in projections):
                raise AssertionError()
            projections[slot] = {'packet':str(path.relative_to(ROOT)), 'scope':scope, 'python':code}
    rows = native.bind(data)['slots']
    raw = []
    for row in rows:
        slot = row['slot']
        row['field'] = 'locus' if slot == 0 else field_rows[slot]['key']
        if slot == 0:
            row['locus_inputs'] = [{'index':r['index'],'key':r['key']} for r in locus]
            locus_packets = ['locus-ctr-ac-root','locus-ctr-root','locus-misc-root','locus-qus-root','locus-scalars-root','locus-uac-root','locus-uac-fresh-count','locus-uar-root']
            row['partial_locus_packets'] = ['research/work-items/RE-009-node115-rmp-'+p for p in locus_packets]
            for p in row['partial_locus_packets']:
                inputs.add(p+'/README.md')
            row['locus_limit'] = 'Partial group: these packets do not cover all sixteen Locus inputs; aux is not a root input.'
        else:
            r = field_rows[slot]['compact']
            row['checkpoint_compact_offset'] = int.from_bytes(bytes.fromhex(r['source_args'][0][1])[-4:],'little')
            row['checkpoint_value_call'] = r['value_call']
        constructor = by_constructor.get(int(row['method_1'],16))
        row['native_allocated_children'] = constructor['count'] if constructor else None
        if constructor:
            body = read_va(data,constructor['start'],constructor['end']-constructor['start'])
            if not (hashlib.sha256(body).hexdigest() == constructor['sha256']):
                raise AssertionError()
            row['constructor_fde'] = [hex(constructor['start']),hex(constructor['end'])]
        shape = by_visitor.get(int(row['method_0'],16))
        row['rust_shape_model'] = None
        if shape:
            body = read_va(data,shape['start'],shape['end']-shape['start'])
            if not (hashlib.sha256(body).hexdigest() == shape['sha256']):
                raise AssertionError()
            model = shapes['models'][shape['model']]
            row['rust_shape_model'] = {'path':'research/work-items/RE-002-node115-elf-root-shapes/shapes.rs','type':model['type'],'shape':model['shape']}
        row['named_projection'] = projections.get(slot)
        row['rust_compact_projection'] = COMPACT + '::compact_exchange_rows' if slot in COMPACT_SLOTS else None
        row['rust_named_decoder'] = None
        row['decoder_status'] = 'not established by this join; named_checkpoint.rs is an encoder'
        row['rust_other_root_visitor'] = 'src/node115-abci/src/abci_hash/vtg_tracker.rs::reduce_vtg_tracker' if slot==32 else None
        vt = int(row['vtable'],16)
        raw.append({'slot':slot,'descriptor_va':hex(vt),'descriptor_file_bytes':read_va(data,vt,40).hex(), 'visit_relocation':row['method_0'],'create_relocation':row['method_1']})
    inputs.update([str(Path('research/work-items')/FIELD_PACKET/'verify.py'), 'tools/abci_state_fields_115.py', 'tools/foundation_lsda_call_site.py', NAMED,COMPACT,'src/node115-abci/src/state/read.rs','src/node115-abci/src/abci_hash/vtg_tracker.rs'])
    named = (ROOT/NAMED).read_text()
    names = re.findall(r'"([^"]+)"', named.split('const EXCHANGE:')[1].split('];')[0])
    if not (names == [r['field'] for r in rows[1:]]):
        raise AssertionError()
    if not ('pub fn encode_named_checkpoint' in named):
        raise AssertionError()
    compact = (ROOT/COMPACT).read_text().split('Ok(vec![')[1].rsplit('])',1)[0]
    matched = re.findall(r'(?:limit|scalar|flag)\((\d+),|index: (\d+),|(last_hlp_cancel_time)\(image\)',compact)
    actual = [int(a or b) if a or b else 15 for a,b,c in matched]
    if not (actual == COMPACT_SLOTS):
        raise AssertionError(actual)
    check_rows(rows)
    return {'target_sha256':SHA,'rows':rows,'raw_descriptors':raw,
            'inputs':{p:digest(ROOT/p) for p in sorted(inputs)},
            'counts':{'slots':59,'named_projection_slots':len(projections),'compact_rust_projection_slots':13,'named_rust_decoders_established':0,
                      'constructor_join_slots':sum(r['native_allocated_children'] is not None for r in rows),
                      'shape_join_slots':sum(r['rust_shape_model'] is not None for r in rows)}}

def controls(rows):
    cases=[]
    bad=copy.deepcopy(rows); bad.pop(); cases.append(('missing slot 58',bad))
    bad=copy.deepcopy(rows); bad[1],bad[2]=bad[2],bad[1]; cases.append(('reordered slots',bad))
    bad=copy.deepcopy(rows); bad[8]['checkpoint_compact_offset']+=8; cases.append(('shifted bridge field',bad))
    bad=copy.deepcopy(rows); bad[0]['locus_inputs'].append({'index':16,'key':'aux'}); cases.append(('fabricated aux root child',bad))
    bad=copy.deepcopy(rows); bad[58]['rust_compact_projection']='fabricated'; cases.append(('unsupported compact Rust claim',bad))
    for name,bad in cases:
        try: check_rows(bad)
        except AssertionError: print('REJECT',name)
        else: raise AssertionError(name)

def main():
    if not (__debug__):
        raise AssertionError('do not use -O')
    subprocess.run([sys.executable,'-B',str(WORK/FIELD_PACKET/'verify.py')],check=True)
    result=build()
    if '--write' in sys.argv:
        (PACKET/'measurements.json').write_text(json.dumps(result,indent=2)+'\n')
    else:
        if not (result == json.loads((PACKET/'measurements.json').read_text())):
            raise AssertionError()
    controls(result['rows'])
    print(json.dumps(result['counts'],sort_keys=True))
    print('PASS: target bytes, 59 field/descriptor joins, recorded constructor and shape bodies, source and packet pins')

if __name__=='__main__': main()
