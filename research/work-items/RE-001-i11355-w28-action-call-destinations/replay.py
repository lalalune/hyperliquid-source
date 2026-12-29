#!/usr/bin/env python3
"""MIT. Offline #115 withheld-copy attribution. No registry or target writes."""
import collections
import functools
import hashlib
import json
import re
from pathlib import Path
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import capstone
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OLD = ['RE-010-alt-action-serializers', 'RE-010-alt-action-deserializers']
EXPLICIT = ['RE-010-i3912-action-serializers-rmp0814',
            'RE-010-i3912-direct-action-serializers',
            'RE-010-i3912-direct-action-decoders-wave2']
def digest(b): return hashlib.sha256(b).hexdigest()
def git(*args): return subprocess.check_output(['git', *args], cwd=ROOT)
def save(p, x): p.write_text(json.dumps(x, sort_keys=True, separators=(',', ':')) + '\n', encoding="utf-8")

class Audit:
    def __init__(self, revision):
        self.revision = revision
        self.inputs = {}
        self.b = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        assert digest(self.b) == SHA, 'target digest'
        self.secs = [s for s in sections(self.b) if s['address'] and s['type'] != 8]
        self.fdes = {r['start']: r for r in eh_frame_records(self.b)[1]}
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self.dyn = {}
        sec = next(s for s in self.secs if s['name'] == '.rela.dyn')
        for off, info, add in struct.iter_unpack('<QQq', self.b[sec['offset']:sec['offset']+sec['size']]):
            self.dyn[off] = (info & 0xffffffff, info >> 32, add)
        reg = self.read_json('research/byte-windows.json')
        self.ws = list(reg.get('windows', []))
        for p in reg.get('shards', []):
            d = self.read_json(p)
            self.ws.extend(d['windows'] if isinstance(d, dict) else d)
        self.ws = [w for w in self.ws if w['target'] == 'node115']
        self.by_source = collections.defaultdict(list)
        for w in self.ws:
            s = w.get('source', {})
            self.by_source[(s.get('path'), s.get('offset', 0), s.get('body_sha256'))].append(w)
        self.docs = {}
        self.records = {}
        for name in OLD + EXPLICIT:
            p = f'research/work-items/{name}/' + ('comparison.json' if name in OLD else 'records.json')
            d = self.read_json(p)
            assert d['target_sha256'] == SHA
            self.docs[name] = d
            self.records[name] = [dict(d['sources'][r['source']], **r) if 'sources' in d else r for r in d['records']]

    @functools.lru_cache(None)
    def read(self, p):
        # Read the pinned main registry, preserving local prior commits. Evidence must agree with current files.
        b = git('show', f'{self.revision}:{p}')
        if not p.startswith('research/byte-windows'):
            assert b == (ROOT / p).read_bytes(), 'current/main evidence differs: ' + p
        self.inputs[p] = digest(b)
        return b

    def read_json(self, p): return json.loads(self.read(p))
    def at(self, va, n):
        for s in self.secs:
            if s['address'] <= va and va+n <= s['address']+s['size']:
                off = s['offset']+va-s['address']
                return self.b[off:off+n]
        raise ValueError(f'unmapped {va:#x}+{n}')
    def file_offset(self, va):
        return next(s['offset']+va-s['address'] for s in self.secs if s['address'] <= va < s['address']+s['size'])
    def body(self, va): return self.at(va, self.fdes[va]['end']-va)
    @functools.lru_cache(None)
    def decoded(self, va):
        body = self.body(va)
        ins = list(self.md.disasm(body, va))
        assert ins and sum(i.size for i in ins) == len(body), f'incomplete decode {va:#x}'
        return ins
    @functools.lru_cache(None)
    def shape(self, va):
        b = bytearray(self.body(va))
        for i in self.decoded(va):
            off = i.address-va
            if i.disp_size == 4 and any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP for o in i.operands):
                b[off+i.disp_offset:off+i.disp_offset+4] = bytes(4)
            if i.imm_size == 4 and (i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP)):
                b[off+i.imm_offset:off+i.imm_offset+4] = bytes(4)
        return bytes(b)
    def destination(self, start, field):
        off = field['offset']
        assert field.get('width', 4) == 4 and field['kind'] in (2,4,9,41,42), 'unsupported relocation'
        matches = [i for i in self.decoded(start) if
                   (i.imm_size == 4 and i.address-start+i.imm_offset == off and (i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP))) or
                   (i.disp_size == 4 and i.address-start+i.disp_offset == off and any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP for o in i.operands))]
        assert len(matches) == 1, f'not an instruction operand {start:#x}+{off}'
        i = matches[0]
        dest = i.address+i.size+struct.unpack('<i', self.at(start+off,4))[0]
        resolved = dest
        dyn = None
        if field['kind'] in (9,41,42):
            dyn = self.dyn.get(dest)
            resolved = dyn[2] if dyn and dyn[0] == 8 else ['dynamic-symbol', *dyn] if dyn and dyn[0] in (1,6) else ['unresolved-slot', dest]
        return dict(instruction_va=hex(i.address), instruction_hex=i.bytes.hex(),
                    instruction=i.mnemonic+' '+i.op_str, operand_va=hex(dest), resolved=resolved,
                    dynamic_relocation=list(dyn) if dyn else None)
    @functools.lru_cache(None)
    def code_pair(self, a, b):
        if a == b: return {'verdict':'same-address'}
        if a not in self.fdes or b not in self.fdes: return {'verdict':'no-fde'}
        ba, bb = self.body(a), self.body(b)
        out = {'reference_length':len(ba), 'copy_length':len(bb), 'reference_sha256':digest(ba), 'copy_sha256':digest(bb)}
        if len(ba) != len(bb): out['verdict'] = 'fde-size-differs'
        elif ba == bb: out['verdict'] = 'identical-body'
        else:
            sa,sb = self.shape(a),self.shape(b)
            out.update(reference_shape_sha256=digest(sa), copy_shape_sha256=digest(sb))
            out['verdict'] = 'displacement-only' if sa == sb else 'code-differs'
            if sa != sb:
                off = next(i for i,(x,y) in enumerate(zip(sa,sb)) if x != y)
                out.update(first_non_displacement_difference=off, reference_excerpt=ba[max(0,off-4):off+12].hex(),copy_excerpt=bb[max(0,off-4):off+12].hex())
        return out
    def candidates(self, name, seed):
        d = self.docs[name]
        n = seed['end']-seed['start']
        out = []
        if seed.get('record_index') is not None:
            sources = [(seed['record_index'], self.records[name][seed['record_index']])]
        else:
            sources = [(j,s) for j,s in enumerate(d['sources']) if s['symbol'] == seed['symbol'] and s.get('bytes',s.get('length')) == n]
        blob = self.read(f'research/work-items/{name}/bodies.bin')
        for idx,s in sources:
            off = s.get('source_offset',s.get('offset'))
            sha = s.get('source_body_sha256',s.get('body_sha256'))
            body = blob[off:off+n]
            if digest(body) != sha: continue
            fields = s['relocations']
            mask = {i for f in fields for i in range(f['offset'],f['offset']+f.get('width',4))}
            assert all(0 <= i < n for i in mask)
            target = self.body(seed['start'])
            if len(target) != n or any(x != y and i not in mask for i,(x,y) in enumerate(zip(body,target))): continue
            key = (f'research/work-items/{name}/bodies.bin',off,sha)
            for w in self.by_source.get(key,[]):
                if w['end']-w['start'] != n or self.fdes.get(w['start'],{}).get('end') != w['end']: continue
                ref = self.body(w['start'])
                assert digest(ref) == w['target_body_sha256']
                if any(x != y and i not in mask for i,(x,y) in enumerate(zip(body,ref))): continue
                out.append((w['start'],idx,s,w,mask,body))
        return sorted(out, key=lambda x:(x[0],x[1]))

    def run(self):
        seeds = collections.defaultdict(list)
        registered = {w['start'] for w in self.ws}
        for name in OLD:
            for idx,r in enumerate(self.records[name]):
                if r['start'] not in registered:
                    seeds[r['start']].append(dict(packet=name,start=r['start'],end=r['end'],symbol=r['symbol'],record_index=idx,origin='unregistered-generator-record'))
        for name in EXPLICIT:
            for r in self.docs[name]['rule_h_withheld']:
                st,en = int(r['start'],16),int(r['end'],16)
                seeds[st].append(dict(packet=name,start=st,end=en,symbol=r['symbol'],origin='explicit-rule-h-withheld'))
        rows = []
        for st, origins in sorted(seeds.items()):
            seed = origins[0]; en = seed['end']; assert all(o['end']==en for o in origins)
            assert self.fdes.get(st,{}).get('end') == en, 'candidate extent'
            hits = [w for w in self.ws if w['start'] < en and st < w['end']]
            row = dict(start=hex(st),end=hex(en),bytes=en-st,file_offset=hex(self.file_offset(st)),
                       fde=self.fdes[st],target_sha256=digest(self.body(st)),origins=origins,
                       registered_overlaps=[dict(id=w['id'],start=hex(w['start']),end=hex(w['end']),component=w['component'],dependency=w.get('dependency')) for w in hits])
            allc = [(o, c) for o in origins for c in self.candidates(o['packet'],o)]
            if not allc:
                row.update(disposition='hold-no-registered-source', reasons=['no-matching-compiled-body-with-registered-anchor'], sites=[])
                rows.append(row);continue
            origin,c = min(allc,key=lambda oc:(oc[1][0],oc[0]['packet'],oc[1][1]))
            ref, idx, src, w, mask, body = c
            owners = [list(owner) for owner in sorted({(c[3]['component'], c[3].get('dependency') or '') for _,c in allc})]
            row.update(reference_window=w['id'], reference_start=hex(ref), source=w['source'],
                       source_record_packet=origin['packet'], source_record_index=idx,
                       source_symbol=src['symbol'],component=w['component'],dependency=w.get('dependency'),
                       candidate_anchor_count=len(allc),candidate_attributions=owners,
                       nonrelocation_differences=0,raw_equal_bytes=sum(x==y for x,y in zip(body,self.body(st))),
                       masked_bytes=len(mask),relocations=src['relocations'])
            sites=[]
            assert len(src['relocations']) == len(src['refers'])
            for f,what in zip(src['relocations'],src['refers']):
                a,b = self.destination(ref,f),self.destination(st,f)
                site=dict(offset=f['offset'],kind=f['kind'],addend=f['addend'],referent_kind=what[0],reference=a,copy=b)
                av,bv = a['resolved'],b['resolved']
                if what[0] == 'symbol':
                    if isinstance(av,int) and isinstance(bv,int): site.update(self.code_pair(av,bv))
                    else: site['verdict']='same-dynamic-symbol' if av==bv and av[0]=='dynamic-symbol' else 'unresolved-dynamic-slot'
                elif what[0] == 'bytes':
                    expected=bytes.fromhex(what[1]); aa=self.at(int(a['operand_va'],16),len(expected));bb=self.at(int(b['operand_va'],16),len(expected))
                    site.update(expected_length=len(expected),expected_sha256=digest(expected),reference_data_sha256=digest(aa),copy_data_sha256=digest(bb),verdict='literal-verified' if aa==bb==expected else 'literal-mismatch')
                elif what[0] == 'table':
                    def table(d,start):
                        base=int(d['operand_va'],16)
                        return [base+struct.unpack('<i',self.at(base+4*i,4))[0]-start for i in range(len(what[1]))]
                    aa,bb=table(a,ref),table(b,st)
                    site.update(expected_offsets=what[1],reference_offsets=aa,copy_offsets=bb,verdict='table-verified' if aa==bb==what[1] else 'table-mismatch')
                else:
                    site['verdict']='same-data-address' if av==bv else 'unresolved-data-object'
                sites.append(site)
            kinds=collections.Counter(s['verdict'] for s in sites)
            reasons=[]
            if any(s['referent_kind']=='symbol' and s['reference']['resolved']!=s['copy']['resolved'] for s in sites): reasons.append('callees-differ')
            if set(kinds)&{'fde-size-differs','code-differs'}: reasons.append('callee-bodies-differ')
            unresolved=set(kinds)&{'no-fde','unresolved-dynamic-slot','literal-mismatch','table-mismatch','unresolved-data-object'}
            reasons.extend(sorted(unresolved))
            if len(owners)>1:reasons.append('source-attribution-ambiguous')
            if hits: disposition='already-registered-overlap'
            elif unresolved or len(owners)>1:disposition='hold-unresolved-referents-or-attribution'
            else:disposition='copy-candidate-callees-differ' if 'callees-differ' in reasons else 'copy-candidate'
            row.update(disposition=disposition,reasons=reasons or ['same-checked-referents'],site_counts=dict(kinds),sites=sites,
                       suggested_label=f"copy of {w['id']}"+('; callees differ' if 'callees-differ' in reasons else ''))
            rows.append(row)
        summary={}
        for status in sorted({r['disposition'] for r in rows}):
            rr=[r for r in rows if r['disposition']==status]
            summary[status]={'windows':len(rr),'bytes':sum(r['bytes'] for r in rr)}
        return dict(target_sha256=SHA,registry_revision=self.revision,summary=summary,window_count=len(rows),
                    window_bytes=sum(r['bytes'] for r in rows),site_counts=dict(collections.Counter(s['verdict'] for r in rows for s in r['sites'])),windows=rows)



def controls(a, result):
    row=next(r for r in result['windows'] if r['disposition']=='copy-candidate-callees-differ')
    st=int(row['start'],16)
    origin=next(o for o in row['origins'] if o['packet']==row['source_record_packet'])
    chosen=a.candidates(origin['packet'],origin)
    assert chosen
    mask=chosen[0][4]
    off=next(i for i in range(row['bytes']) if i not in mask)
    original=a.b
    absolute=a.file_offset(st)+off
    altered=bytearray(original);altered[absolute]^=1;a.b=bytes(altered)
    assert not a.candidates(origin['packet'],origin), 'non-relocation corruption accepted'
    a.b=original
    shortened=dict(origin,end=origin['end']-1)
    assert not a.candidates(origin['packet'],shortened), 'shortened extent accepted'
    field=next(f for f in row['relocations'] if f['kind']==4)
    before=a.destination(st,field)
    absolute=a.file_offset(st)+field['offset']
    altered=bytearray(original)
    value=struct.unpack_from('<i',altered,absolute)[0]
    struct.pack_into('<i',altered,absolute,value+1)
    a.b=bytes(altered);a.decoded.cache_clear()
    # Source-shape match alone accepts this; destination evidence must expose it.
    assert a.candidates(origin['packet'],origin)
    after=a.destination(st,field)
    assert after['resolved']==before['resolved']+1
    a.b=original;a.decoded.cache_clear()
    return {'nonrelocation_byte_flip':'rejected', 'shortened_extent':'rejected',
            'rel32_plus_one':'shape still matches; destination changed and detected',
            'control_window':hex(st),'control_relocation_offset':field['offset']}



def corroborate(result):
    lines=[subprocess.check_output(['objdump','--version'],text=True).splitlines()[0]]
    for verdict in ['fde-size-differs','code-differs','displacement-only','same-dynamic-symbol','literal-verified','unresolved-data-object']:
        r,s=next((r,s) for r in result['windows'] for s in r['sites'] if s['verdict']==verdict)
        lines.append('\nwindow '+r['start']+' reference '+r['reference_start']+' verdict '+s['verdict'])
        for side in ['reference','copy']:
            v=s[side];start=int(v['instruction_va'],16);end=start+len(bytes.fromhex(v['instruction_hex']))
            cmd=['objdump','-d','-M','intel','--insn-width=16','--start-address='+hex(start),'--stop-address='+hex(end),'artifacts/node/115/hl-node']
            out=subprocess.check_output(cmd,text=True,cwd=ROOT)
            expected=' '.join(v['instruction_hex'][i:i+2] for i in range(0,len(v['instruction_hex']),2))
            assert expected in out,'objdump byte disagreement'
            assert re.search(r'\b'+v['operand_va'][2:]+r'\b',out.lower()),'objdump destination disagreement'
            lines.extend([' '.join(cmd),out.rstrip()])
    return '\n'.join(lines)+'\n'


def pair_table(result):
    names=['start','end','bytes','disposition','component','dependency','reference_window','reference_start','suggested_label','reasons']
    rows=['\t'.join(names)]
    for r in result['windows']:
        rows.append('\t'.join(','.join(r[n]) if n=='reasons' else str(r.get(n) or '') for n in names))
    return '\n'.join(rows)+'\n'


def main():
    write='--write' in sys.argv
    meta_path=HERE/'inputs.json'
    revision=git('rev-parse','origin/main').decode().strip() if write else json.loads(meta_path.read_text(encoding="utf-8"))['registry_revision']
    a=Audit(revision)
    result=a.run()
    result['controls']=controls(a,result)
    raw=corroborate(result)
    result['controls']['objdump_instruction_checks']=12
    fourth=a.read_json('research/work-items/RE-010-i3912-direct-action-decoders/comparison.json')
    result['unaddressed_aggregate']={'packet':'RE-010-i3912-direct-action-decoders',
        'reported_withheld_count':fourth['rule_h_withheld_count'],
        'reported_withheld_bytes':fourth['rule_h_withheld_bytes'],
        'reason':'archive retains only accepted records; withheld address list not retained; no claim of recovering this population'}
    table=pair_table(result)
    for p in ('tools/elf_index.py','tools/fde_extents.py'):
        a.read(p)
    metadata=dict(registry_revision=revision,source_checkout_revision=git('rev-parse','HEAD').decode().strip(),
                  input_sha256=a.inputs,tools={'python':sys.version.split()[0],'capstone':capstone.__version__},
                  target_sha256=SHA)
    if write:
        save(HERE/'measurements.json',result);save(meta_path,metadata)
        (HERE/'raw-objdump.txt').write_text(raw, encoding="utf-8")
        (HERE/'windows.tsv').write_text(table, encoding="utf-8")
    else:
        expected=json.loads((HERE/'measurements.json').read_text(encoding="utf-8"))
        assert result==expected,'measurement drift'
        assert raw==(HERE/'raw-objdump.txt').read_text(encoding="utf-8"),'objdump drift'
        assert table==(HERE/'windows.tsv').read_text(encoding="utf-8"),'pair table drift'
        pinned=json.loads(meta_path.read_text(encoding="utf-8"));assert a.inputs==pinned['input_sha256'],'input drift'
    print(json.dumps({k:v for k,v in result.items() if k!='windows'},sort_keys=True,indent=2))
    print('PASS static replay; captured binaries executed: false')

if __name__=='__main__':main()
