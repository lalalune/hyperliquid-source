#!/usr/bin/env python3
"""MIT. Rebuild two evm-rpc functions and compare #115 exception metadata; never execute ELFs."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records, sections, uleb, sleb
from elf_index import unwind_index

PRIOR = HERE.parent / 'RE-011-node115-evm-rpc-identity-batch-2'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET = ROOT / 'artifacts/node/115/hl-node'

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def digest(b):
    return hashlib.sha256(b).hexdigest()

def compare(a, b, masks=()):
    ma, mb = bytearray(a), bytearray(b)
    for start, size in masks:
        require(start + size <= min(len(a), len(b)), 'mask bounds')
        ma[start:start+size] = mb[start:start+size] = bytes(size)
    return dict(target_length=len(a), rebuilt_length=len(b), raw_equal=a == b,
                raw_differences=[dict(offset=i, target=a[i] if i < len(a) else None,
                                      rebuilt=b[i] if i < len(b) else None)
                                 for i in range(max(len(a), len(b)))
                                 if a[i:i+1] != b[i:i+1]],
                masks=[dict(offset=o, width=n) for o,n in masks], normalized_equal=ma == mb)

def record(blob, offset):
    require(0 <= offset <= len(blob)-8, 'record header bounds')
    n, = struct.unpack_from('<I', blob, offset)
    require(4 <= n < 0xffffffff and offset+4+n <= len(blob), 'record extent')
    return blob[offset:offset+4+n]

def cie_parts(raw):
    require(raw[8:9] == b'\x01', 'CIE version 1')
    end = raw.index(0, 9)
    aug = raw[9:end].decode()
    require(aug == 'zPLR', 'expected zPLR')
    ca, p = uleb(raw, end+1, len(raw))
    da, p = sleb(raw, p, len(raw))
    ra = raw[p]; p += 1
    n, p = uleb(raw, p, len(raw)); ae = p+n
    require(raw[p] == 0x9b and raw[p+5:ae] == b'\x1b\x1b', 'CIE encodings')
    return dict(augmentation=aug, code_alignment=ca, data_alignment=da,
                return_register=ra, personality_field=p+1, cfi=raw[ae:].hex())

def fde_parts(raw):
    n, p = uleb(raw, 16, len(raw))
    require(n == 4 and p == 17 and p+n <= len(raw), 'FDE augmentation')
    return dict(range=struct.unpack_from('<I', raw, 12)[0], cfi=raw[p+n:].hex())

def relocs(elf, idx):
    result = {}
    for sec in elf.iter_sections():
        if sec['sh_type'] != 'SHT_RELA' or sec['sh_info'] != idx:
            continue
        symtab = elf.get_section(sec['sh_link'])
        for r in sec.iter_relocations():
            s = symtab.get_symbol(r['r_info_sym'])
            result[r['r_offset']] = dict(type=r['r_info_type'], addend=r['r_addend'],
                symbol=s.name, section=s['st_shndx'], value=s['st_value'])
    return result

def reject(fn, label):
    try:
        fn()
    except (ValueError, IndexError, struct.error):
        return label
    raise ValueError('control accepted: '+label)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:2])
    data = TARGET.read_bytes()
    require(digest(data) == SHA, 'target digest')
    prior = runpy.run_path(str(PRIOR / 'verify.py'))
    decoder_path = HERE.parent / 'RE-002-node115-elf-relro-lsda/census.py'
    decode = runpy.run_path(str(decoder_path))['decode']
    secs = {s['name']: s for s in sections(data)}
    cies, fdes = eh_frame_records(data)
    by_start = {f['start']: f for f in fdes}
    headers = {r['start']: r['fde'] for r in unwind_index(data)[1]}
    lsda_starts = sorted(f['lsda'] for f in fdes if f['lsda'])
    def read(va, size):
        hits = [s for s in secs.values() if s['type'] != 8 and s['address'] <= va and va+size <= s['address']+s['size']]
        require(len(hits) == 1, 'unique VA binding')
        s, = hits
        off = s['offset']+va-s['address']
        return data[off:off+size]
    def target_record(va):
        n, = struct.unpack('<I', read(va,4))
        return read(va,n+4)
    dynamic = {}
    s = secs['.rela.dyn']
    for off,info,add in struct.iter_unpack('<QQq',data[s['offset']:s['offset']+s['size']]):
        dynamic[off] = dict(type=info & 0xffffffff, symbol_index=info >> 32, addend=add)
    rows = []
    with tempfile.TemporaryDirectory(prefix='w43-', dir=ROOT/'work') as tmp:
        functions = prior['build'](Path(tmp))
        obj, = Path(tmp).glob('limbin.lim*.rcgu.o')
        blob = obj.read_bytes()
        elf = ELFFile(io.BytesIO(blob))
        syms = elf.get_section_by_name('.symtab')
        ei, = [i for i,s in enumerate(elf.iter_sections()) if s.name == '.eh_frame']
        eh = elf.get_section(ei).data()
        er = relocs(elf,ei)
        frames = {}
        pos = 0
        while pos < len(eh):
            raw = record(eh,pos)
            cid, = struct.unpack_from('<I',raw,4)
            if cid:
                r = er[pos+8]
                require(r['type'] == 2 and r['value']+r['addend'] == 0, 'FDE initial relocation')
                frames[r['section']] = (pos,raw,pos+4-cid)
            pos += len(raw)
        for name,start,end,*_ in prior['SPECS']:
            symbol, = [s for s in syms.iter_symbols() if s.name.startswith('_ZN3lim') and f'{len(name)}{name}17h' in s.name]
            require(symbol['st_value'] == 0 and symbol['st_size'] == end-start, 'symbol extent')
            idx = symbol['st_shndx']
            body = elf.get_section(idx).data()
            require(len(body) == end-start, 'section extent')
            br = relocs(elf,idx)
            require(all(r['type'] in (2,4,9) and r['addend'] == -4 for r in br.values()), 'body relocation types')
            masks = [dict(offset=o,type=r['type'],addend=r['addend'],width=4) for o,r in br.items()]
            binding = prior['measure'](read(start,end-start),start,end,body,masks)
            prior['controls'](read(start,end-start),start,end,body,masks)
            f = by_start[start]
            require(f['end'] == end and headers[start] == f['fde'], 'target FDE and header binding')
            op,of,ocp = frames[idx]
            oc = record(eh,ocp)
            tf,tc = target_record(f['fde']),target_record(f['cie'])
            fp,cp = fde_parts(of),cie_parts(oc)
            require(fp['range'] == end-start, 'object FDE range')
            require(cie_parts(tc) == cp, 'CIE non-pointer fields')
            fcmp = compare(tf,of,[(4,4),(8,4),(17,4)])
            ccmp = compare(tc,oc,[(cp['personality_field'],4)])
            lr = er[op+17]
            require(lr['type'] == 2 and lr['value']+lr['addend'] == 0, 'LSDA relocation')
            ls = elf.get_section(lr['section'])
            require(ls.name == '.gcc_except_table.'+symbol.name and not relocs(elf,lr['section']), 'LSDA ownership and no relocations')
            ol = ls.data()
            next_lsda = lsda_starts[lsda_starts.index(f['lsda'])+1]
            tl = read(f['lsda'],next_lsda-f['lsda'])
            ld = decode(ol,0,len(ol))
            td = decode(tl,0,len(tl))
            require(ld[0] == len(ol) and td[0] == len(tl), 'complete LSDA extents')
            require(not ld[2] and not td[2], 'no positive type filters')
            require(all(a+n <= end-start and (not p or p < end-start) for a,n,p,_,_ in td[1]), 'call-site and landing-pad bounds')
            lcmp = compare(tl,ol)
            pr = er[ocp+cp['personality_field']]
            require(pr['type'] == 2 and pr['addend'] == 0, 'CIE personality relocation')
            inner = relocs(elf,pr['section'])
            personality = inner[pr['value']]
            require(personality['symbol'] == 'rust_eh_personality' and personality['type'] == 1, 'object personality slot')
            slot = cies[f['cie']]['personality_slot']
            controls = []
            for label,raw,mask,flip in [('FDE CFI',of,[(4,4),(8,4),(17,4)],21),
                                        ('CIE CFI',oc,[(cp['personality_field'],4)],len(oc)-3),
                                        ('LSDA call-site',ol,[],5)]:
                bad = bytearray(raw); bad[flip] ^= 1
                controls.append(reject(lambda: require(compare(raw,bad,mask)['normalized_equal'],'changed bytes'), label+' bit flip'))
                controls.append(reject(lambda: require(compare(raw,raw[:-1],mask)['normalized_equal'],'truncated'), label+' truncation'))
            bad = bytearray(of); bad[12] ^= 1
            controls.append(reject(lambda: require(compare(of,bad,[(4,4),(8,4),(17,4)])['normalized_equal'],'range mismatch'), 'FDE range bit flip'))
            controls.append(reject(lambda: record(of[:-1],0), 'record parser truncation'))
            rows.append(dict(name=name, target_start=hex(start), target_end=hex(end), symbol=symbol.name,
                body=dict(target_sha256=digest(read(start,end-start)),rebuilt_sha256=digest(body),comparison=binding,
                          relocations=[dict(offset=o,**r) for o,r in br.items()]),
                target_fde=f, target_cie=cies[f['cie']], hdr_binding=True,
                object=dict(eh_frame_offset=op,cie_offset=ocp,text_section=idx,lsda_section=ls.name,
                            initial_location_relocation=er[op+8],lsda_relocation=lr,personality_relocation=pr,
                            personality_slot_relocation=personality),
                personality_target_dynamic_relocation=dynamic[slot],
                fde=dict(target_hex=tf.hex(),rebuilt_hex=of.hex(),comparison=fcmp,target_fields=fde_parts(tf),rebuilt_fields=fp),
                cie=dict(target_hex=tc.hex(),rebuilt_hex=oc.hex(),comparison=ccmp,fields=cp),
                lsda=dict(target_va=hex(f['lsda']),next_target_lsda=hex(next_lsda),target_hex=tl.hex(),rebuilt_hex=ol.hex(),
                          comparison=lcmp,target_decoded=td,rebuilt_decoded=ld), controls=controls))
    inputs = prior['INPUTS']+[PRIOR/'verify.py',decoder_path,ROOT/'tools/fde_extents.py',ROOT/'tools/elf_index.py',
                             ROOT/'tools/byte_progress.py',HERE.parent/'RE-002-node115-std-census/census.py']
    doc = dict(target_sha256=SHA,component='evm-rpc',issues=[11364,3929],
        versions=dict(rustc=subprocess.check_output(['rustc','+1.95.0','--version','--verbose'],text=True).strip(),
                      python=sys.version,pyelftools=elftools.__version__,
                      readelf=subprocess.check_output(['readelf','--version'],text=True).splitlines()[0]),
        build_options=['--edition=2021','-O','-C overflow-checks=yes','-C codegen-units=1',
                       'support: --crate-type=rlib','lim: --extern support=libsupport.rlib --crate-name lim -C lto=thin -C save-temps'],
        inputs={str(p.relative_to(ROOT)):digest(p.read_bytes()) for p in inputs},records=rows)
    output = json.dumps(doc,indent=2)+'\n'
    if args.write:
        (HERE/'measurements.json').write_text(output, encoding="utf-8")
    else:
        require(json.loads((HERE/'measurements.json').read_text(encoding="utf-8")) == json.loads(output), 'measurement replay drift')
    for r in rows:
        print(r['name'],r['target_start'], 'FDE',r['fde']['comparison']['normalized_equal'],
              'CIE',r['cie']['comparison']['normalized_equal'],'LSDA raw',r['lsda']['comparison']['raw_equal'],
              'call sites',len(r['lsda']['target_decoded'][1]), 'controls',len(r['controls']))
    print('Rebuilt and statically compared both functions; captured and rebuilt ELFs never executed.')

if __name__ == '__main__':
    main()
