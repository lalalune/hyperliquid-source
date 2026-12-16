#!/usr/bin/env python3
"""RE-001: node115 snapshot-associated raw selectors and dispatch, static only."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from artifacts import ROOT
from elf_index import sections
from fde_extents import fde_extents
from foundation_millis import decode_export

TARGET=ROOT/'artifacts/node/115/hl-node'
PACKET=ROOT/'research/work-items/RE-001-node115-snapshot-selection'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SPEC_SHA='e61de0886ddac9190bedd9fad03a55605cfb9f96e3918cfb0d63669b8f413de1'
MAINS=[0x22b6490,0x22b6cd0,0x22b7510,0x22b7d50]
WRAPPERS=[0x273bb10,0x273bd20]
U64=(1<<64)-1


def specification():
    raw=(PACKET/'spec.json').read_bytes()
    if hashlib.sha256(raw).hexdigest()!=SPEC_SHA:raise ValueError('snapshot specification changed')
    return json.loads(raw)


def read(data,va,n):
    matches=[s for s in sections(data) if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size']]
    if len(matches)!=1:raise ValueError('expected unique file-backed mapping')
    s=matches[0];off=s['offset']+va-s['address'];return off,bytes(data[off:off+n])


def parameters(data,a):
    if a not in MAINS:raise ValueError('outside measured selector bodies')
    for site,raw in [(a+0x1f,'48f7d8'),(a+0x22,'0f'),(a+0x478,'4883f8'),(a+0x43b,'48837c2440')]:
        value=bytes.fromhex(raw)
        if read(data,site,len(value))[1]!=value:raise ValueError('selector opcode changed')
    return {'condition':read(data,a+0x23,1)[1][0],
            'threshold':struct.unpack('<b',read(data,a+0x47b,1)[1])[0]&U64,
            'mode_equal':struct.unpack('<b',read(data,a+0x440,1)[1])[0]&U64,
            'all_buffer_offset':struct.unpack('<i',read(data,a+0x35,4)[1])[0],
            'all_count_offset':struct.unpack('<i',read(data,a+0x3c,4)[1])[0],
            'all_stride':struct.unpack('<i',read(data,a+0x40,4)[1])[0],
            'raw_exit_tag':struct.unpack('<H',read(data,a+0x5f3,2)[1])[0]}


def local_route(p,word,count):
    """Abstract branch predicate for valid raw words; not an instruction emulator."""
    if not 0<=word<=U64 or not 0<=count<=U64:raise ValueError('outside raw u64 domain')
    overflow=word==1<<63  # exact 64-bit NEG overflow condition
    if p['condition']==0x81:explicit=not overflow
    elif p['condition']==0x80:explicit=overflow
    else:raise ValueError('unsupported NEG condition')
    if not explicit:return 'all-collection-route'
    return 'limit-exit-route' if count>=p['threshold'] else 'explicit-selection-route'


def exit_helper_parameters(data):
    for va,raw in [(0x2308124,'0fb707'),(0x2308127,'3d'),(0x230815c,'3d'),(0x2308163,'05'),(0x2308168,'83f8')]:
        b=bytes.fromhex(raw)
        if read(data,va,len(b))[1]!=b:raise ValueError('exit helper opcode changed')
    return {'lower':struct.unpack('<I',read(data,0x2308128,4)[1])[0],
            'upper':struct.unpack('<I',read(data,0x230815d,4)[1])[0],
            'bias':struct.unpack('<i',read(data,0x2308164,4)[1])[0],
            'table_last':struct.unpack('<b',read(data,0x230816a,1)[1])[0]&0xffffffff}


def exit_helper_projection(p,tag):
    if not 0<=tag<=0xffff:raise ValueError('outside raw u16 tag domain')
    if p['lower']<tag<=p['upper'] and ((tag+p['bias'])&0xffffffff)>p['table_last']:
        return 'return-without-internal-call'
    return 'unclosed-other-tag-route'


def check(condition, message):
    if not condition:
        raise ValueError(message)


def _relocation_sections(data, rows):
    # Only the alloc dynamic relocation tables the loader applies
    # (.rela.dyn/.rela.plt/.rel.dyn/.rel.plt); non-alloc debug tables
    # such as .rela.debug_info are section-relative and never applied.
    # A duplicated relocation-section name (including a non-relocation
    # shadow reusing the name) must not decide which table is read.
    tables = [s for s in rows if s['type'] in (4, 9)
              and s['flags'] & 2  # SHF_ALLOC
              and s['name'] in ('.rela.dyn', '.rela.plt',
                                '.rel.dyn', '.rel.plt')]
    entry_sizes = []
    if tables:
        check(len(data) >= 64, 'Malformed ELF header')
        shoff = struct.unpack_from('<Q', data, 40)[0]
        shentsize, shnum = struct.unpack_from('<HH', data, 58)
        check(shentsize >= 64 and shnum == len(rows)
              and shoff + shentsize * shnum <= len(data),
              'Malformed ELF section table')
        entry_sizes = [struct.unpack_from(
            '<Q', data, shoff + i * shentsize + 56)[0]
            for i in range(shnum)]
    for section in tables:
        check(sum(s['name'] == section['name'] for s in rows) == 1,
              f"Duplicate relocation section: {section['name']}")
        entry = 24 if section['type'] == 4 else 16
        check(entry_sizes[rows.index(section)] == entry,
              f"Malformed relocation section: {section['name']}")
        check(section['size'] % entry == 0
              and 0 <= section['offset']
              and section['offset'] + section['size'] <= len(data),
              f"Malformed relocation section: {section['name']}")
    return tables


def relocations(data):
    out = {}
    seen_offsets = set()
    rows = sections(data)
    for section in _relocation_sections(data, rows):
        blob = data[section['offset']:section['offset'] + section['size']]
        if section['type'] == 9:  # SHT_REL: 16-byte records, no addend
            for cursor in range(0, len(blob), 16):
                offset, info = struct.unpack_from('<QQ', blob, cursor)
                kind = info & 0xFFFFFFFF
                check(kind != 8,
                      'RELATIVE relocation in an SHT_REL table carries '
                      'an implicit addend this reader cannot verify')
                check(offset not in seen_offsets,
                      f'Duplicate relocation for slot: {hex(offset)}')
                seen_offsets.add(offset)
            continue
        for cursor in range(0, len(blob), 24):
            offset, info, addend = struct.unpack_from('<QQq', blob, cursor)
            kind = info & 0xFFFFFFFF
            check(kind != 8 or info >> 32 == 0,
                  'RELATIVE relocation carries a symbol index')
            check(offset not in seen_offsets,
                  f'Duplicate relocation for slot: {hex(offset)}')
            seen_offsets.add(offset)
            if kind == 8:  # R_X86_64_RELATIVE
                check(addend >= 0,
                      'RELATIVE relocation has a negative addend')
            out[offset] = (info, addend)
    return out


def analyze(data):
    spec=specification();params={}
    helper=exit_helper_parameters(data)
    if helper!={'lower':239,'upper':351,'bias':-240,'table_last':25}:
        raise ValueError('exit helper relation changed')
    for va,prefix,dst in [(0x230812c,b'\x7f',0x230815c),(0x2308161,b'\x7f',0x23081b6),(0x230816b,b'\x0f\x87',0x2308274)]:
        code=read(data,va,len(prefix)+(1 if len(prefix)==1 else 4))[1]
        delta=struct.unpack('<b' if len(prefix)==1 else '<i',code[len(prefix):])[0]
        if code[:len(prefix)]!=prefix or va+len(code)+delta!=dst:raise ValueError('exit helper transfer changed')
    if read(data,0x2308274,8)[1]!=bytes.fromhex('4883c4085b415ec3'):
        raise ValueError('exit helper epilogue changed')
    for index,a in enumerate(MAINS):
        p=parameters(data,a);field=0x7c8 if index in [0,2] else 0x1338
        if p!={'condition':0x81,'threshold':101,'mode_equal':1,'all_buffer_offset':field,
               'all_count_offset':field+8,'all_stride':0x510,'raw_exit_tag':0x158}:
            raise ValueError('snapshot selector relation changed')
        for off,prefix,dst in [(0x22,b'\x0f\x81',0x474),(0x47c,b'\x0f\x83',0x5da),(0x446,b'\x0f\x85',0x530)]:
            code=read(data,a+off,6)[1]
            if code[:2]!=prefix or a+off+6+struct.unpack_from('<i',code,2)[0]!=a+dst:raise ValueError('snapshot branch transfer changed')
        params[hex(a)]=p
    for a in WRAPPERS:
        for off,raw in [(0x14,'4585c0'),(0x1d,'41bc01000000'),(0x23,'48b80000000000000080'),
                        (0x2d,'48ffc0'),(0x4e,'807f1a00'),(0x8d,'4531e4'),
                        (0x90,'48b80000000000000080'),(0x9a,'48ffc0')]:
            b=bytes.fromhex(raw)
            if read(data,a+off,len(b))[1]!=b:raise ValueError('wrapper selector/normalization changed')
    rels=relocations(data)
    for a,row in spec['relocations'].items():
        if rels.get(int(a))!=tuple(row):raise ValueError('snapshot relocation changed')
    path=b'info_server/src/save_l4_snapshots.rs'
    if read(data,0x4318ae,len(path))[1]!=path:raise ValueError('snapshot source path changed')
    for a,col in [(0x642cd18,45),(0x642cd30,80)]:
        if read(data,a+8,16)[1]!=struct.pack('<QII',len(path),51,col):raise ValueError('snapshot source Location changed')
    for o in spec['owners']:
        for site,target in o['direct_calls'].items():
            site=int(site);code=read(data,site,5)[1]
            if code[0]!=0xe8 or site+5+struct.unpack_from('<i',code,1)[0]!=target:raise ValueError('snapshot direct call changed')
        for site,r in o['rip_bindings'].items():
            site=int(site);prefix=bytes.fromhex(r['prefix']);code=read(data,site,len(prefix)+4)[1]
            if code[:len(prefix)]!=prefix or site+len(code)+struct.unpack_from('<i',code,len(prefix))[0]!=r['target']:raise ValueError('snapshot RIP binding changed')
    _,fs,_=fde_extents(data);frames={(f['start'],f['end']):f for f in fs};owners=[]
    for o in spec['owners']:
        a,b=o['start'],o['end']
        if (a,b) not in frames:raise ValueError('snapshot FDE changed')
        offset,body=read(data,a,b-a)
        if hashlib.sha256(body).hexdigest()!=o['sha256']:raise ValueError('snapshot instruction/dataflow changed')
        raw={}
        for kind in ['fde','cie']:
            va=frames[a,b][kind];n=struct.unpack('<I',read(data,va,4)[1])[0]+4
            raw[kind]={'va':hex(va),'bytes_hex':read(data,va,n)[1].hex()}
        owners.append({'start':hex(a),'end':hex(b),'bytes':b-a,'instructions':o['instructions'],
                       'file_offset':hex(offset),'sha256':o['sha256'],'frames':raw})
    return {'target_sha256':SHA,'spec_sha256':SPEC_SHA,'owners':owners,'parameters':params,
            'exit_helper_parameters':helper,'selected_exit_helper_route':exit_helper_projection(helper,0x158),
            'wrapper_special_word':hex((1<<63)+1),'main_all_word':hex(1<<63),
            'wrapper_mode':'raw incoming R8d nonzero maps to1, zero maps to0; main compares received R8 qword to1',
            'dispatch':'wrapper0 byte+0x1a nonzero->main0, zero->main2; wrapper1 nonzero->main3, zero->main1; special word uses separate collection-builder path',
            'captured_code_executed':False,
            'limits':'Raw selector/length gates and distinct measured call routes only. Concrete request enum, asset identity, collection helpers, output-format/file effects, serializer, ownership/unwind closure, all callers, Rust reconstruction and component gates remain unproved.'}


def generate(binary,output):
    data=binary.read_bytes()
    if len(data)!=105896032 or hashlib.sha256(data).hexdigest()!=SHA:raise ValueError('expected pinned node115')
    report=analyze(data);spec=specification();output.mkdir(parents=True,exist_ok=True);frame_lines=[]
    with tempfile.TemporaryDirectory() as directory:
        snapshot=Path(directory)/'node115.elf';snapshot.write_bytes(data)
        frames=subprocess.check_output(['readelf','-wf',str(snapshot)],text=True)
        for o in spec['owners']:
            a,b=o['start'],o['end'];rows=[l for l in frames.splitlines() if f'pc={a:016x}..{b:016x}' in l]
            if len(rows)!=1:raise ValueError('native snapshot FDE disagreement')
            frame_lines.extend(rows)
            asm=subprocess.check_output(['objdump','-d','-M','intel','--insn-width=16',f'--start-address={a:#x}',f'--stop-address={b:#x}',str(snapshot)],text=True)
            ins=decode_export(asm,a,b,read(data,a,b-a)[1]);required={int(v) for v in o['direct_calls']}|{int(v) for v in o['rip_bindings']}
            if a==0x2308120:required|={0x2308124,0x2308127,0x230812c,0x230815c,0x2308161,0x2308163,0x2308168,0x230816b,0x2308274}
            if a in MAINS:required|={a+v for v in [0x1f,0x22,0x43b,0x446,0x478,0x47c]}
            if len(ins)!=o['instructions'] or not required<=set(ins):raise ValueError('native snapshot instruction disagreement')
            (output/f'{a:x}.objdump.txt').write_bytes(asm.replace(str(snapshot),'<authenticated-node115>').encode('utf-8'))
        raw=subprocess.check_output(['readelf','-rW',str(snapshot)],text=True)
        rows=[l for l in raw.splitlines() if any(l.startswith(f'{int(a):016x} ') for a in spec['relocations'])]
        if len(rows)!=len(spec['relocations']):raise ValueError('native snapshot relocation disagreement')
        (output/'selected-relocations.txt').write_bytes(('\n'.join(rows)+'\n').encode('utf-8'))
    (output/'frames.txt').write_bytes(('\n'.join(frame_lines)+'\n').encode('utf-8'))
    (output/'records.json').write_bytes((json.dumps(report,indent=2)+'\n').encode('utf-8'))
    return report


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--binary',type=Path,default=TARGET)
    ap.add_argument('--output',type=Path,default=ROOT/'work/snapshot-selection115');args=ap.parse_args()
    r=generate(args.binary,args.output);print(json.dumps({'functions':len(r['owners']),'bytes':sum(x['bytes'] for x in r['owners']),'executed':False}))
