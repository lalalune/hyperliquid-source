#!/usr/bin/env python3
"""MIT. Static-only full helper/data comparison; no ELF is executed."""
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, __version__ as capstone_version
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from x86_115 import Image, EvidenceError
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CASES = {'fork': (0x2e85e20, 400, 0x2e85d70, 0x14cfefe, 0x64e0190),
         'vendor': (0x2e73950, 387, 0x2e725e0, 0x2a64d0d, 0x64e70b8)}

def require(ok, why):
    if not ok:
        raise ValueError(why)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def decode(b, a):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    rows = list(cs.disasm(b, a))
    require(sum(i.size for i in rows) == len(b), 'incomplete decode')
    return rows

def rip(i):
    return [i.address+i.size+o.mem.disp for o in i.operands
            if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]

def disassembly(b, a):
    return [f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
            for i in decode(b, a)]

def read(im, a, n):
    off = im.offset(a)
    require(n > 0 and im.offset(a+n-1) == off+n-1, 'read extent')
    return im.blob[off:off+n]

def build(work, owner, negative=False):
    path = work / (owner + ('-negative' if negative else '') + '.o')
    cmd = ['rustc', '--crate-name', 'error_kind_data', '--edition=2021',
           '--crate-type=lib', '-C', 'opt-level=3', '-C', 'overflow-checks=yes',
           '--emit=obj', str(PACKET/'model.rs'), '-o', str(path)]
    if owner == 'vendor': cmd += ['--cfg', 'vendor']
    if negative: cmd += ['--cfg', 'negative']
    subprocess.run(cmd, check=True, capture_output=True, cwd=ROOT)
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    sections = {n: s.data() for n,s in enumerate(elf.iter_sections()) if s['sh_type'] != 'SHT_NOBITS'}
    names = {n:s.name for n,s in enumerate(elf.iter_sections())}
    syms = elf.get_section_by_name('.symtab')
    symbol, = [s for s in syms.iter_symbols() if s.name == 'describe']
    code = symbol['st_shndx']
    require(symbol['st_value'] == 0 and symbol['st_size'] == len(sections[code]), 'symbol extent')
    reloc = {}
    for sec in elf.iter_sections():
        if sec['sh_type'] != 'SHT_RELA': continue
        table = elf.get_section(sec['sh_link'])
        rows = []
        for r in sec.iter_relocations():
            s = table.get_symbol(r['r_info_sym'])
            require(r['r_info_type'] == 2, 'unexpected relocation kind')
            rows.append(dict(offset=r['r_offset'], section=s['st_shndx'],
                             value=s['st_value'], addend=r['r_addend'], symbol=s.name))
        reloc[sec['sh_info']] = rows
    return dict(code=code, sections=sections, names=names, reloc=reloc,
                object_sha256=sha(path.read_bytes()))

def compare(obj, im, address, extent):
    code = obj['code']; body = obj['sections'][code]
    actual = read(im,address,extent)
    if len(body) != extent:
        return dict(accepted=False, reason='extent mismatch', source_size=len(body), target_size=extent)
    rels = obj['reloc'][code]
    masked = {j for r in rels for j in range(r['offset'], r['offset']+4)}
    differences = [j for j,(a,b) in enumerate(zip(body,actual)) if a != b]
    bad = [j for j in differences if j not in masked]
    report = dict(accepted=False, source_size=len(body), target_size=extent,
                  raw_equal_bytes=extent-len(differences), raw_difference_offsets=differences,
                  non_relocation_difference_offsets=bad, masked_bytes=len(masked), data=[])
    if bad: return report
    # Compiler relocation symbols determine source sections and all table extents.
    bindings = []
    for r in rels:
        at = r['offset']; target = address+at+4+struct.unpack_from('<i',actual,at)[0]
        source = r['value']+r['addend']+4
        require(r['section'] != code, 'unexpected direct code edge')
        bindings.append((r['section'], source, target))
    boundaries = {i.address for i in decode(actual,address)}
    for sec,start,target in bindings:
        ends = [s for k,s,_ in bindings if k == sec and s > start]
        end = min(ends) if ends else len(obj['sections'][sec])
        expected = obj['sections'][sec][start:end]
        got = read(im,target,len(expected))
        rr = [r for r in obj['reloc'].get(sec,[]) if start <= r['offset'] < end]
        row = dict(source_section=obj['names'][sec], source_start=start,
                   target_va=hex(target), file_offset=hex(im.offset(target)), size=len(expected),
                   target_hex=got.hex(), source_hex=expected.hex(), edges=[])
        masks = {j for r in rr for j in range(r['offset']-start,r['offset']-start+4)}
        ok = all(a == b for j,(a,b) in enumerate(zip(expected,got)) if j not in masks)
        for r in rr:
            off = r['offset']-start
            # PC32 table entries are relative to the table base. Addends include entry offsets.
            dest = target+struct.unpack_from('<i',got,off)[0]
            source_dest = r['value']+r['addend']-off
            if r['section'] == code:
                equal = dest == address+source_dest
                edge = dict(entry=off, kind='CFG', target_va=hex(dest), source_code_offset=source_dest, equal=equal)
                require(0 <= source_dest < len(body), 'source CFG range')
                require(address+source_dest in boundaries, 'CFG instruction boundary')
            else:
                sb = obj['sections'][r['section']][source_dest:]
                require(bool(sb) and not obj['reloc'].get(r['section']), 'unexpected data recursion')
                tb = read(im,dest,len(sb)); equal = tb == sb
                edge = dict(entry=off, kind='literal', target_va=hex(dest), size=len(sb),
                            source_hex=sb.hex(), target_hex=tb.hex(), equal=equal)
            row['edges'].append(edge); ok &= equal
        row['equal'] = ok
        report['data'].append(row)
    report['accepted'] = all(r['equal'] for r in report['data'])
    return report

def linkage(im, owner, a, display, site, slot):
    require(im.relative()[slot] == display, 'Display slot')
    ds,de=im.exact_fde(display); b=read(im,ds,de-ds)
    require(len(b)==138, 'Display FDE')
    calls=[]
    for i in decode(b,ds):
        if i.mnemonic == 'call' and i.bytes[0] == 0xe8:
            dest=i.address+5+struct.unpack_from('<i',i.bytes,1)[0]
            require(dest == a,'description callee'); calls.append(hex(i.address))
    require(len(calls)==2,'both Display branches')
    start,end=im.fde(site); cb=read(im,start,end-start); rows=decode(cb,start)
    at,=[i for i in rows if i.address==site]
    require(slot in rip(at),'consumer Display edge')
    witnesses=[]
    for i in rows:
        for dest in rip(i):
            if dest not in im.relative(): continue
            try:
                size,line,col=struct.unpack('<QII',read(im,dest+8,16))
                if not 10 <= size <= 250: continue
                path=read(im,im.relative()[dest],size).decode()
            except (ValueError,UnicodeDecodeError): continue
            if 'z_forks/hyper-fork/' in path or '/z_vendor/hyper/' in path:
                witnesses.append(dict(site=hex(i.address),location=hex(dest),path=path,line=line,column=col))
    require(len(witnesses)==1,'selected owner witness')
    expected='z_forks/hyper-fork/' if owner=='fork' else '/z_vendor/hyper/'
    require(expected in witnesses[0]['path'],'owner path')
    other='/z_vendor/hyper/' if owner=='fork' else 'z_forks/hyper-fork/'
    require(other not in witnesses[0]['path'],'swapped owner control')
    return dict(display_start=hex(ds),display_end=hex(de),display_sha256=sha(b),
                display_disassembly=disassembly(b,ds),calls=calls,slot=hex(slot),
                consumer_start=hex(start),consumer_end=hex(end),consumer_sha256=sha(cb),
                consumer_site=hex(site),consumer_instruction=disassembly(bytes(at.bytes),site),witnesses=witnesses)

def main():
    version=subprocess.check_output(['rustc','--version'],text=True).strip()
    require(version=='rustc 1.95.0 (59807616e 2026-04-14)','pinned compiler')
    blob=(ROOT/'artifacts/node/115/hl-node').read_bytes(); require(sha(blob)==SHA,'target identity')
    im=Image(blob)
    seeds=json.loads((ROOT/'research/catalogue/seed-candidates.json').read_text(encoding="utf-8"))
    require(seeds['binary_sha256']==SHA,'seed binding')
    work=ROOT/'work/worker47-round7';work.mkdir(parents=True,exist_ok=True)
    temp=Path(tempfile.mkdtemp(prefix='replay-',dir=work))
    (temp/'second').mkdir()
    objs={o:build(temp,o) for o in CASES}
    prior_path=ROOT/'research/work-items/RE-002-node115-vendor-overflow-census/census.json'
    prior=json.loads(prior_path.read_text(encoding="utf-8"))
    old,=[r for r in prior['records'] if r['start']==CASES['fork'][0]]
    source_blob=(prior_path.parent/prior['bodies']['path']).read_bytes()
    require(sha(source_blob)==prior['bodies']['sha256'],'prior source archive')
    old_body=source_blob[old['source_offset']:old['source_offset']+400]
    require(sha(old_body)==old['source_body_sha256'],'prior source body')
    require(old['candidate_versions']==['0.14.16'],'prior source provenance')
    require(old['source_body_sha256']==sha(objs['fork']['sections'][objs['fork']['code']]),'licensed reference code agreement')
    report=dict(prior_reference=dict(path=str(prior_path.relative_to(ROOT)),sha256=sha(prior_path.read_bytes()),symbol=old['symbol'],candidate_versions=old['candidate_versions'],source_body_sha256=old['source_body_sha256']),target_sha256=SHA,rustc=version,capstone=capstone_version,
                model_sha256=sha((PACKET/'model.rs').read_bytes()),seed_count=len(seeds['items']),cases={})
    for owner,(a,n,display,site,slot) in CASES.items():
        require(im.exact_fde(a)==(a,a+n),'complete target FDE')
        obj=objs[owner];second=build(temp/'second',owner)
        require(obj==second,'two fresh object builds differ')
        positive=compare(obj,im,a,n);require(positive['accepted'],'positive comparison')
        negative=compare(build(temp,owner,True),im,a,n)
        require(not negative['accepted'] and not negative['non_relocation_difference_offsets'], 'literal negative must fail data only')
        negative['data']=[r for r in negative['data'] if not r['equal']]
        other=objs['vendor' if owner=='fork' else 'fork']
        cross=compare(other,im,a,n);require(not cross['accepted'],'cross-profile negative')
        body=read(im,a,n); code=obj['sections'][obj['code']]
        masks={j for r in obj['reloc'][obj['code']] for j in range(r['offset'],r['offset']+4)}
        # Every unmasked byte corruption must fail; avoid rechecking the graph for early code failures.
        count=0
        for k in range(n):
            if k in masks:continue
            mutant=dict(obj);mutant['sections']=dict(obj['sections'])
            change=bytearray(code);change[k]^=1;mutant['sections'][obj['code']]=bytes(change)
            require(not compare(mutant,im,a,n)['accepted'],'code mutation accepted');count+=1
        for delta in [-1,1]:
            require(not compare(obj,im,a,n+delta)['accepted'],'extent mutation accepted')
        # Mutate each retained data region, including every relative table entry and literal.
        data_count=0
        im.blob=bytearray(im.blob)
        for row in positive['data']:
            ranges=[(int(row['target_va'],16),row['size'])]
            ranges += [(int(e['target_va'],16),e['size']) for e in row['edges'] if e['kind']=='literal']
            for address,size in ranges:
                for k in range(size):
                    offset=im.offset(address+k);im.blob[offset]^=1
                    try:
                        try: accepted=compare(obj,im,a,n)['accepted']
                        except (ValueError,EvidenceError):
                            accepted=False
                        require(not accepted,'data corruption accepted')
                    finally:im.blob[offset]^=1
                    data_count+=1
        masked_count=0
        for k in sorted(masks):
            offset=im.offset(a+k);im.blob[offset]^=1
            try:
                try: accepted=compare(obj,im,a,n)['accepted']
                except (ValueError,EvidenceError): accepted=False
                require(not accepted,'masked code displacement corruption accepted')
            finally:im.blob[offset]^=1
            masked_count+=1
        report['cases'][owner]=dict(start=hex(a),end=hex(a+n),file_offset=hex(im.offset(a)),
             target_body_sha256=sha(body),source_body_sha256=sha(code),source_body_hex=code.hex(),
             relocations=obj['reloc'][obj['code']],disassembly=disassembly(body,a),positive=positive,
             negative_literal=negative,cross_profile=cross,two_builds_equal=True,
             linkage=linkage(im,owner,a,display,site,slot),
             controls=dict(code_mutations=count,data_mutations=data_count,masked_code_mutations=masked_count,extent_mutations=2,swapped_owner_rejected=True))
    encoded=json.dumps(report,indent=2,sort_keys=True)+'\n'
    output=temp/'observations.json';output.write_text(encoded, encoding="utf-8")
    expected=PACKET/'observations.json'
    if expected.exists():require(expected.read_text(encoding="utf-8")==encoded,'recorded observations differ')
    print('PASS: two complete helpers, all compiler-linked CFG/string/length data, two fresh builds per profile')
    print('PASS: compiled literal and cross-profile negatives; code/data/extent/owner controls')
    print('Output:',output.relative_to(ROOT))

if __name__=='__main__':main()
