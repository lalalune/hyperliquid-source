#!/usr/bin/env python3
"""MIT. Static compiler/ELF comparison only; never execute generated or target code."""
import importlib.util
import io
import copy
import re
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
spec = importlib.util.spec_from_file_location('ownership_base', ROOT / 'research/work-items/RE-002-i3929-forks-ownership-decoded-length/replay.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
read, sha, require, insns, rip = base.read, base.sha, base.require, base.insns, base.rip
LEAVES = [(0x2e705d0, 'vendor', 0x6457f50, 0x2e70900, 0x64e76d8),
          (0x2e8c990, 'fork', 0x645ce50, 0x2e8ccc0, 0x64e0508)]
# Address-taken consumers independently witnessed by embedded panic Locations.
SITES = {0x14e15bb: 'fork', 0x14e1674: 'fork', 0x16d2940: 'fork',
         0x1729101: 'fork', 0x2b04bcd: 'vendor', 0x2b04c05: 'vendor',
         0x2b08e43: 'fork', 0x2b08efc: 'fork'}
LENGTHS = {52: 6, 103: 7, 128: 14, 162: 1, 217: 2, 332: 2, 355: 1}

def disasm(b, address):
    return [f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in insns(b, address)]

def compile_probe(directory, cfg=None):
    directory.mkdir()
    cmd = ['rustc', '--crate-name', 'encoder_kind', '--edition', '2021',
           '-C', 'opt-level=3', '-C', 'overflow-checks=yes', '-C', 'lto=thin',
           '-C', 'save-temps', str(PACKET / 'model.rs'), '-o', str(directory / 'probe')]
    if cfg:
        cmd += ['--cfg', cfg]
    subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True)
    found = []
    for p in directory.glob('*encoder_kind*.o'):
        e = ELFFile(io.BytesIO(p.read_bytes()))
        table = e.get_section_by_name('.symtab')
        for symbol in table.iter_symbols():
            if 'encoder_kind..Kind' in symbol.name and symbol['st_size']:
                found.append((e, table, symbol))
    require(len(found) == 1, 'unique Kind compiler symbol')
    e, table, symbol = found[0]
    def extract(s):
        idx, start, size = s['st_shndx'], s['st_value'], s['st_size']
        body = e.get_section(idx).data()[start:start+size]
        relocs = []
        for sec in e.iter_sections():
            if sec['sh_type'] != 'SHT_RELA' or sec['sh_info'] != idx:
                continue
            for r in sec.iter_relocations():
                off = r['r_offset'] - start
                if not 0 <= off < size:
                    continue
                sy = table.get_symbol(r['r_info_sym'])
                require(r['r_info_type'] in (2, 4, 9), 'unexpected relocation type')
                require(r['r_addend'] == -4, 'unexpected relocation addend')
                relocs.append(dict(offset=off, kind=r['r_info_type'], width=4,
                    addend=r['r_addend'], symbol=sy.name or e.get_section(sy['st_shndx']).name,
                    section=sy['st_shndx'], value=sy['st_value'], symbol_size=sy['st_size']))
        return dict(symbol=s.name, body_hex=body.hex(), sha256=sha(body), size=size,
                    relocations=relocs)
    parent = extract(symbol)
    # Bind the numeric formatter through the compiler's real call relocation.
    calls = [r for r in parent['relocations'] if r['kind'] == 4]
    require(len(calls) == 2 and len({(r['section'], r['value']) for r in calls}) == 1,
            'two numeric call edges')
    funcs = [s for s in table.iter_symbols() if s['st_info']['type'] == 'STT_FUNC'
             and s['st_size'] and s['st_shndx'] == calls[0]['section']
             and s['st_value'] == calls[0]['value']]
    require(len(funcs) == 1, 'unique numeric callee')
    helper = extract(funcs[0])
    # ThinLTO may retain string/table definitions in another compiler object.
    external = {}
    for p in directory.glob('*.o'):
        de = ELFFile(io.BytesIO(p.read_bytes()))
        dt = de.get_section_by_name('.symtab')
        if dt is None: continue
        for ds in dt.iter_symbols():
            if ds.name and isinstance(ds['st_shndx'], int):
                external.setdefault(ds.name, []).append((de, dt, ds))
    # Retain compiler data, including the whole padding adapter vtable.
    for obj in (parent, helper):
        for r in obj['relocations']:
            if r['kind'] != 2:
                continue
            de, dt, idx, value = e, table, r['section'], r['value']
            symbol_size = r['symbol_size']
            if not isinstance(idx, int):
                definitions = external.get(r['symbol'], [])
                require(len(definitions) == 1, 'unique external data definition: '+r['symbol'])
                de, dt, ds = definitions[0]
                idx, value = ds['st_shndx'], ds['st_value']
                symbol_size = ds['st_size']
            data = de.get_section(idx).data()
            if obj is parent:
                n = 48 if r['offset'] == 287 else LENGTHS[r['offset']]
            else:
                # Full referenced symbol extent (or section for a section symbol).
                n = symbol_size or len(data) - value
                require(n in (2, 16, 200), f'unexpected numeric data length {n}: '+data[value:].hex())
            r['data_hex'] = data[value:value+n].hex()
            if obj is parent and r['offset'] == 287:
                entries = []
                for sec in de.iter_sections():
                    if sec['sh_type'] != 'SHT_RELA' or sec['sh_info'] != idx:
                        continue
                    for rr in sec.iter_relocations():
                        off = rr['r_offset'] - value
                        if 0 <= off < n:
                            sy = dt.get_symbol(rr['r_info_sym'])
                            entries.append(dict(offset=off, kind=rr['r_info_type'],
                                addend=rr['r_addend'], symbol=sy.name))
                r['vtable_relocations'] = entries
    return parent, helper

def masked_equal(obj, target):
    b = bytes.fromhex(obj['body_hex'])
    mask = {i for r in obj['relocations'] for i in range(r['offset'], r['offset']+4)}
    return len(b) == len(target) and all(x == y for i,(x,y) in enumerate(zip(b,target)) if i not in mask)

def compare(obj, target, address, im, numeric=None):
    b = bytes.fromhex(obj['body_hex'])
    if len(b) != len(target):
        return dict(accepted=False, source_size=len(b), target_size=len(target), reason='extent')
    mask = {i for r in obj['relocations'] for i in range(r['offset'],r['offset']+4)}
    differences = [i for i,(x,y) in enumerate(zip(b,target)) if x != y]
    refs = []
    for r in obj['relocations']:
        off = r['offset']
        dest = address+off+4+struct.unpack_from('<i',target,off)[0]
        row = dict(offset=off, destination=hex(dest), symbol=r['symbol'])
        if 'vtable_relocations' in r:
            data = read(im,dest,48)
            row.update(header_hex=data[:24].hex(), header_equal=data[:24] == bytes.fromhex(r['data_hex'])[:24], methods=[])
            for rr in r['vtable_relocations']:
                require(rr['kind'] == 1 and rr['addend'] == 0, 'vtable source relocation')
                va = im.relative().get(dest+rr['offset'])
                require(va is not None, 'target vtable relocation')
                st,en = im.exact_fde(va)
                row['methods'].append(dict(offset=rr['offset'],source_symbol=rr['symbol'],
                    target=hex(va),end=hex(en),sha256=sha(read(im,st,en-st))))
            require([v['offset'] for v in row['methods']] == [24,32,40], 'vtable method extent')
            row['equal'] = row['header_equal']
        elif 'data_hex' in r:
            expected = bytes.fromhex(r['data_hex'])
            actual = read(im,dest,len(expected))
            row.update(actual_hex=actual.hex(),equal=actual==expected)
        elif r['kind'] == 4:
            row['equal'] = dest == numeric
        else:
            helper = im.relative().get(dest)
            require(helper is not None, 'target GOT relocation')
            st,en = im.exact_fde(helper)
            row.update(helper=hex(helper),end=hex(en),sha256=sha(read(im,st,en-st)),equal=True)
        refs.append(row)
    bad = [i for i in differences if i not in mask]
    return dict(accepted=not bad and all(r['equal'] for r in refs), raw_equal_bytes=len(b)-len(differences),
                non_relocation_bytes=len(b)-len(mask), raw_difference_offsets=differences,
                non_relocation_differences=bad,references=refs)

def witnesses(im, ds):
    out=[]
    for i in ds:
        for d in rip(i):
            if d not in im.relative(): continue
            try:
                n,line,col=struct.unpack('<QII',read(im,d+8,16))
                if not 10<=n<=250: continue
                path=read(im,im.relative()[d],n).decode()
                if base.owner_from_path(path):
                    out.append(dict(site=hex(i.address),location=hex(d),path=path,line=line,column=col))
            except (ValueError,UnicodeDecodeError): pass
    return out

def main():
    version=subprocess.check_output(['rustc','--version'],text=True).strip()
    require(version=='rustc 1.95.0 (59807616e 2026-04-14)','rustc version')
    blob=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(sha(blob)==base.SHA,'target digest')
    im=base.Image(blob)
    seed=json.loads((ROOT/'research/catalogue/seed-candidates.json').read_text(encoding="utf-8"))
    require(seed['binary_sha256']==base.SHA,'seed identity')
    work=ROOT/'work/worker47-round5';work.mkdir(parents=True,exist_ok=True)
    temp=Path(tempfile.mkdtemp(prefix='encoder-kind-',dir=work))
    pos,helper=compile_probe(temp/'positive1')
    require((pos,helper)==compile_probe(temp/'positive2'),'two build equality')
    label,label_helper=compile_probe(temp/'negative-label','negative_label')
    signed,signed_helper=compile_probe(temp/'negative-signed','negative_signed')
    report=dict(target_sha256=base.SHA,tools=dict(rustc=version,capstone=base.capstone_version),
        source_sha256=sha((PACKET/'model.rs').read_bytes()),seed_items=len(seed['items']),
        two_builds_equal=True,compiler_parent=pos,compiler_numeric=helper,
        negative_label=label,negative_signed_numeric=signed_helper,leaves=[],consumers=[],controls={})
    mutated=0
    data_mutated=0
    for address,owner,vtable,parent,slot in LEAVES:
        st,en=im.exact_fde(address);target=read(im,st,en-st)
        require(en-st==377,'Kind FDE')
        ds=insns(target,st)
        calls=[i.operands[0].imm for i in ds if i.mnemonic=='call' and i.op_str.startswith('0x')]
        require(len(calls)==2 and calls[0]==calls[1],'target numeric edges')
        numeric=calls[0];hs,he=im.exact_fde(numeric);hb=read(im,hs,he-hs)
        pc=compare(pos,target,address,im,numeric);hc=compare(helper,hb,numeric,im)
        lc=compare(label,target,address,im,numeric)
        require(pc['accepted'] and hc['accepted'],'positive complete-body comparison '+json.dumps([pc,hc]))
        require(masked_equal(label,target) and not lc['accepted'],'same code wrong label control')
        require(not masked_equal(signed_helper,hb),'signed numeric control')
        # Check full ABI header and the callback relocation (32-byte Debug vtable).
        require(read(im,vtable,24)==struct.pack('<QQQ',0,16,8),'Kind vtable header')
        require(im.relative().get(vtable+24)==address,'Kind callback binding')
        require(im.relative().get(slot)==parent,'Writing callback binding')
        ps,pe=im.exact_fde(parent);pb=read(im,ps,pe-ps);pds=insns(pb,ps)
        edges=[i for i in pds if vtable in rip(i)]
        require(len(edges)==2,'two Writing -> Kind vtable references')
        checks=0
        for obj,targ in ((pos,target),(helper,hb)):
            for n in range(len(targ)):
                if any(r['offset']<=n<r['offset']+4 for r in obj['relocations']):continue
                changed=bytearray(targ);changed[n]^=1
                require(not masked_equal(obj,changed),'unmasked corruption accepted');checks+=1
            require(not masked_equal(obj,targ[:-1]) and not masked_equal(obj,targ+b'\0'),'extent corruption accepted')
        mutated+=checks
        for obj,targ,addr,num in ((pos,target,st,numeric),(helper,hb,hs,None)):
            for j,r in enumerate(obj['relocations']):
                if 'data_hex' not in r or 'vtable_relocations' in r:continue
                for n in range(len(bytes.fromhex(r['data_hex']))):
                    changed=copy.deepcopy(obj)
                    b=bytearray.fromhex(r['data_hex']);b[n]^=1
                    changed['relocations'][j]['data_hex']=b.hex()
                    require(not compare(changed,targ,addr,im,num)['accepted'],'literal corruption accepted')
                    data_mutated+=1
        require(not compare(pos,target,st,im,numeric+1)['accepted'],'wrong callee accepted')
        report['leaves'].append(dict(owner=owner,start=hex(st),end=hex(en),file_offset=hex(im.offset(st)),
            sha256=sha(target),disassembly=disasm(target,st),positive=pc,label_control=lc,
            numeric=dict(start=hex(hs),end=hex(he),file_offset=hex(im.offset(hs)),sha256=sha(hb),
                         disassembly=disasm(hb,hs),positive=hc,signed_control_rejected=True),
            kind_vtable=hex(vtable),kind_vtable_hex=read(im,vtable,32).hex(),writing=hex(parent),
            writing_end=hex(pe),writing_sha256=sha(pb),writing_slot=hex(slot),
            writing_edges=[disasm(i.bytes,i.address)[0] for i in edges]))
    # Enumerate precisely the RIP MOV/LEA and indirect CALL/JMP encodings used
    # by this frontier; admit only instruction boundaries in containing FDEs.
    text_base,text=im.text_bytes();found={}
    slots={r[4]:r[1] for r in LEAVES}
    pattern=rb'[\x48\x4c][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]|\xff[\x15\x25]'
    for m in re.finditer(pattern,text):
        off,n=m.start(),len(m[0])
        dest=text_base+off+n+4+struct.unpack_from('<i',text,off+n)[0]
        if dest in slots:found[text_base+off]=slots[dest]
    require(found==SITES,'consumer frontier')
    for site,owner in SITES.items():
        _,_,_,parent,slot=next(r for r in LEAVES if r[1]==owner)
        st,en=im.fde(site);body=read(im,st,en-st);ds=insns(body,st)
        i,=[i for i in ds if i.address==site]
        require(i.mnemonic=='mov' and rip(i)==[slot],'consumer instruction binding')
        ws=witnesses(im,ds);base.check_owner(owner,ws)
        try:base.check_owner('fork' if owner=='vendor' else 'vendor',ws)
        except ValueError:pass
        else:raise ValueError('swapped ownership accepted')
        report['consumers'].append(dict(site=hex(site),start=hex(st),end=hex(en),sha256=sha(body),
            callback=hex(parent),owner=owner,witness_count=len(ws),witnesses=ws[:2],
            excerpt=[disasm(i.bytes,i.address)[0] for i in ds if site-7<=i.address<=site+14]))
    tables=[bytes.fromhex(r['data_hex']) for r in helper['relocations'] if 'data_hex' in r]
    pairs,=[b for b in tables if len(b)==200]
    require(pairs==''.join(f'{i:02d}' for i in range(100)).encode(),'complete decimal pair object')
    require(b'0123456789abcdef' in tables and b'0123456789ABCDEF' in tables and b'0x' in tables,'hex objects')
    def decimal(v):
        chunks=[]
        while v>=100:
            v,rem=divmod(v,100);chunks.append(pairs[2*rem:2*rem+2].decode())
        return str(v)+''.join(reversed(chunks))
    boundaries=[0,9,10,99,100,999,1000,9999,10000,9999999,10000000,(1<<63)-1,1<<63,(1<<64)-1]
    report['static_boundaries']=[]
    for v in boundaries:
        require(decimal(v)==str(v),'decimal data boundary')
        signed_value=v if v<1<<63 else v-(1<<64)
        report['static_boundaries'].append(dict(value=str(v),decimal=str(v),lower_hex=format(v,'x'),
            upper_hex=format(v,'X'),negative_signed_decimal=str(signed_value)))
    report['controls']=dict(unmasked_mutations_rejected=mutated,literal_mutations_rejected=data_mutated,
        wrong_callee_rejected=2,extent_mutations_rejected=8,
        wrong_label_rejected=2,signed_numeric_rejected=2,swapped_owners_rejected=len(SITES))
    encoded=json.dumps(report,indent=2)+'\n'
    (temp/'observations.json').write_text(encoded, encoding="utf-8")
    if '--record' in sys.argv:(PACKET/'observations.json').write_text(encoded, encoding="utf-8")
    else:require(json.loads((PACKET/'observations.json').read_text(encoding="utf-8"))==report,'recorded observations mismatch')
    print('node115',base.SHA)
    print('Two builds equal; 2 complete 377-byte Kind bodies and 2 complete',helper['size'],'byte numeric callees match outside compiler relocations.')
    print('Eight consumer edges, four Writing-to-Kind edges, two ABI vtables checked.')
    print('Controls:',json.dumps(report['controls'],sort_keys=True))
    print('No target/probe execution; no identity gate or exact fork revision claim.')

if __name__=='__main__':main()
