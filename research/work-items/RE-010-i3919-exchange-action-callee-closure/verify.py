"""Static closure audit; no captured instructions executed and no comparison credit."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import load_image
from byte_progress import digest, require
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = '9b586d10f9'
STARTS = (0x2c3cb80, 0x2c3cf30, 0x2c3d2e0)
ENDS = (0x2c3cf30, 0x2c3d2d8, 0x2c3d692)
PARENTS = (0x2c3a010, 0x2c3c2b0, 0x2c6bbf0)
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True

def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def read(image, va, size):
    at = image.offset(va)
    return image.blob[at:at+size]

def edges(body, start):
    out = []
    insns = list(MD.disasm(body, start))
    require(sum(i.size for i in insns) == len(body), 'complete decode')
    for i in insns:
        if i.mnemonic != 'call':
            continue
        b = bytes(i.bytes)
        if b[0] == 0xe8:
            kind, offset = 'direct', 1
        elif b[:2] == b'\xff\x15':
            kind, offset = 'got', 2
        else:
            raise AssertionError('unresolved call form')
        dest = i.address+i.size+struct.unpack_from('<i', b, offset)[0]
        out.append(dict(site=hex(i.address), kind=kind, destination=hex(dest), bytes=b.hex()))
    return out

def frozen_registry():
    def get(p):
        return json.loads(subprocess.check_output(['git', 'show', BASE+':'+p], cwd=ROOT))
    index = get('research/byte-windows.json')
    return [w for p in [None, *index['shards']] for w in (get(p) if p else index)['windows'] if w['target']=='node115']

def main(save):
    image = load_image(expected=SHA)
    windows = frozen_registry()
    spec = importlib.util.spec_from_file_location('rate', HERE.parent/'RE-010-i3919-exchange-user-rate-check/verify.py')
    rate = importlib.util.module_from_spec(spec); spec.loader.exec_module(rate)
    dynamic = rate.dynamic_symbols(image)
    rows, assembly = [], []
    controls = 0
    for start, end, parent in zip(STARTS, ENDS, PARENTS):
        require(image.exact_fde(start)==(start,end), 'full FDE')
        overlaps = [w['id'] for w in windows if w['start']<end and start<w['end']]
        require(not overlaps, 'pre-existing comparison overlap')
        body = read(image,start,end-start)
        calls = edges(body,start)
        for call in calls:
            dest = int(call['destination'],16)
            resolved = image.relative().get(dest) if call['kind']=='got' else dest
            if resolved is None:
                require(dest in dynamic, 'unresolved GOT')
                call['resolved'] = dynamic[dest]
            else:
                call['resolved'] = hex(resolved)
                fde = image.exact_fde(resolved) if resolved != 0x63f0a50 else None
                if fde is None:
                    stub = read(image,resolved,6)
                    require(stub[:2] == b'\xff\x25', 'unwind PLT instruction')
                    slot = resolved+6+struct.unpack_from('<i',stub,2)[0]
                    call['plt_slot'] = hex(slot)
                    section = image.named['.rela.plt']
                    entries = [r for r in struct.iter_unpack('<QQq',image.blob[section['offset']:section['offset']+section['size']]) if r[0] == slot and r[1] & 0xffffffff == 7]
                    require(len(entries)==1, 'unique PLT relocation')
                    index = entries[0][1] >> 32
                    at = image.named['.dynstr']['offset'] + struct.unpack_from('<I',image.blob,image.named['.dynsym']['offset']+24*index)[0]
                    name = image.blob[at:image.blob.index(b'\0',at)].decode()
                    require(name == '_Unwind_Resume', 'PLT symbol')
                    call['plt_symbol'] = name
                call['fde'] = [hex(x) for x in fde] if fde else None
                require(fde is not None or resolved==0x63f0a50, 'destination not FDE or unwind PLT')
                call['registrations'] = [dict(id=w['id'], component=w['component'], dependency=w.get('dependency')) for w in windows if w['start']==resolved and fde and w['end']==fde[1]]
            # Detect every altered call operand without consulting any body digest.
            for k in range(4):
                bad = bytearray(body)
                off = int(call['site'],16)-start+(1 if call['kind']=='direct' else 2)+k
                bad[off] ^= 1
                changed = edges(bad,start)
                require(next(c for c in changed if c['site']==call['site'])['destination'] != call['destination'], 'operand control')
                controls += 1
        pstart, pend = image.exact_fde(parent)
        sites = [c for c in edges(read(image,pstart,pend-pstart),pstart) if int(c['destination'],16)==start]
        require(len(sites)==(2 if start==STARTS[2] else 3), 'pinned parent calls')
        for site in sites:
            bad=bytearray(read(image,pstart,pend-pstart))
            off=int(site['site'],16)-pstart+1
            alternate=next(s for s in STARTS if s!=start)
            struct.pack_into('<i',bad,off,alternate-int(site['site'],16)-5)
            changed=edges(bad,pstart)
            require(next(c for c in changed if c['site']==site['site'])['destination']==hex(alternate),'caller redirect')
            controls+=1
        inc_start = start+0x17
        inc = read(image,inc_start,0x16)
        expected = bytes.fromhex('488b425848ffc048c7c1ffffffff480f45c848894a58' if start!=STARTS[2] else '488b415848ffc048c7c1ffffffff480f45c848894b58')
        require(inc==expected, 'saturating increment')
        dec = bytes.fromhex('488b43584883f8014883d0ff48894358')
        require(body.count(dec)==1, 'unique saturating decrement')
        # Every byte in these semantic anchors is checked independently of SHA.
        def anchors_ok(raw):
            return raw[0x17:0x17+len(expected)] == expected and raw.count(dec) == 1
        require(anchors_ok(body), 'counter anchors')
        for anchor, off in ((expected,0x17),(dec,body.index(dec))):
            for k in range(len(anchor)):
                bad=bytearray(body);bad[off+k]^=1
                require(not anchors_ok(bad),'arithmetic byte control');controls+=1
        rows.append(dict(start=hex(start),end=hex(end),sha256=digest(body),parent=hex(parent),caller_sites=sites,calls=calls,increment_site=hex(inc_start),increment=expected.hex(),decrement_site=hex(start+body.index(dec)),decrement=dec.hex()))
        assembly.extend(f'{i.address:#x}: {bytes(i.bytes).hex()}  {i.mnemonic} {i.op_str}'.rstrip() for i in MD.disasm(body,start))
    result=dict(target_sha256=SHA,registry_commit=BASE,capstone=capstone.__version__,rows=rows)
    text='\n'.join(assembly)+'\n'
    if save:
        (HERE/'records.json').write_text(json.dumps(result,indent=2)+'\n')
        (HERE/'disassembly.txt').write_text(text)
    require(json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_220_0034)==result,'record drift')
    require((HERE/'disassembly.txt').read_text()==text,'disassembly drift')
    print('node115',SHA,'capstone',capstone.__version__)
    print('3 complete FDEs;',sum(e-s for s,e in zip(STARTS,ENDS)),'bytes; 8 pinned caller sites')
    print(sum(len(r['calls']) for r in rows),'resolved calls;',controls,'operand/arithmetic controls')
    print('No overlaps at',BASE,'; no windows registered; identity remains false')
    # Existing Rust reconstruction replay; adds no new byte or helper credit.
    replay=subprocess.check_output([sys.executable,str(HERE.parent/'RE-010-i3919-exchange-user-rate-check/verify.py')],cwd=ROOT,text=True)
    require('two builds agree; 1 records, 273 bytes' in replay,'two clean builds')
    print(replay,end='')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--save',action='store_true');main(p.parse_args().save)
