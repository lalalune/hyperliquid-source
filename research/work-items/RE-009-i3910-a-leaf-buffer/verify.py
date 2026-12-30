"""Independent BufWriter constructor: no placement or target-derived source operands."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('vectors', HERE.parent/'RE-009-i3910-a-snapshot-vectors/verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
START = 0x141ad30

def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def imports(image):
    return {a: image.symbol(info >> 32, True)[0] for a,info,_ in image.relas('.rela.dyn') if info & 0xffffffff == 6}

def verify(target, row, source):
    v.check(row['start'] == START, 'start')
    v.check([(r['offset'], r['size'], r['type'], r['addend']) for r in row['relocations']] == [(o, 4, 9, -4) for o in (14, 34, 89, 112)], 'relocation fields')
    v.check(target.frames[START]['end'] == row['end'] == START + len(source), 'extent')
    v.check(v.sha(source) == row['source_sha256'], 'source digest')
    body = target.read('.text', START, len(source))
    result = v.compare(source, body, row['relocations'])
    v.check(result['relocation_qualified'], 'difference outside relocations')
    for r in row['relocations']:
        slot = v.rel32(body, START, r['offset'])
        v.check(slot == r['target_slot'], 'target slot')
        destination = imports(target).get(slot) if r['name'] == 'memcpy' else target.got.get(slot)
        v.check(destination == r['target_destination'], 'target callee')
        v.check(v.rel32(source, row['source_va'], r['offset']) == r['source_slot'], 'source slot')
    return result

def verify_callers(target, callers):
    v.check([r['start'] for r in callers] == [0x14193f0, 0x14196d0, 0x3d5e820], 'caller set')
    for row in callers:
        start, end = row['start'], row['end']
        v.check(target.frames[start]['end'] == end, 'caller extent')
        body = target.read('.text', start, end-start)
        v.check(v.sha(body) == row['sha256'], 'caller digest')
        # mov esi, 32768 immediately before direct call to the helper.
        if start == 0x3d5e820:
            sites = [i for i in range(len(body)-9) if body[i:i+6] == bytes.fromhex('be00800000e8') and v.rel32(body,start,i+6) == START]
        else:
            sites = [i for i in range(len(body)-10) if body[i:i+7] == bytes.fromhex('bf00800000ff15') and v.rel32(body,start,i+7) == 0x64df480]
            v.check(target.got[0x64df480] == 0x6355830, 'caller allocator')
            v.check(bytes.fromhex('48c70300800000') in body, 'inlined buffer capacity')
        v.check(len(sites) == 1, 'caller buffer capacity and destination')
    return len(callers)

def extract(target, binary):
    image = v.Image(binary)
    symbols = [image.symbol(i) for i in range(image.sections['.symtab']['size']//24)]
    candidates = [s for s in symbols if 'snapshot_leaf_buffer6buffer17h' in s[0] and s[3] == 2]
    v.check(len(candidates) == 1, 'unique symbol')
    name,va,size,_ = candidates[0]
    v.check(image.frames[va]['end'] == va+size, 'source FDE')
    source = image.read('.text', va, size)
    fields = []
    for site,info,addend in image.relas('.rela.text'):
        if not va <= site < va+size: continue
        symbol,callee,_,_ = image.symbol(info >> 32)
        if symbol == '_rjem_malloc': slot,dest = 0x64df480,0x6355830
        elif symbol == 'memcpy': slot,dest = 0x64df508,'memcpy'
        else:
            v.check('raw_vec12handle_error' in symbol, 'unexpected callee')
            slot,dest = 0x64df498,0x141e264
        v.check(info & 0xffffffff == 9 and addend == -4, 'relocation kind')
        offset = site-va
        source_slot = v.rel32(source, va, offset)
        resolved = imports(image).get(source_slot) if symbol == 'memcpy' else image.got.get(source_slot)
        v.check(resolved == ('memcpy' if symbol == 'memcpy' else callee), 'source callee')
        fields.append(dict(offset=offset,size=4,type=9,addend=-4,name=symbol,source_slot=source_slot,source_destination=resolved,target_slot=slot,target_destination=dest))
    v.check(len(fields)==4, 'four calls')
    row = dict(start=START,end=target.frames[START]['end'],symbol=name,source_va=va,source_sha256=v.sha(source),relocations=fields)
    row['comparison'] = verify(target,row,source)
    row['target_sha256'] = v.sha(target.read('.text',START,size))
    return row,source

def main():
    p=argparse.ArgumentParser(); p.add_argument('--build',action='store_true'); p.add_argument('--generate',action='store_true'); a=p.parse_args()
    target=v.Image(ROOT/'artifacts/node/115/hl-node',target=True)
    print('validated leaf callers:', verify_callers(target,json.loads((HERE/'callers.json').read_text())))
    if a.build:
        out=ROOT/'work/storage-a/build'
        subprocess.run(['cargo','+1.95.0','rustc','--offline','--locked','--release','--manifest-path',str(HERE/'Cargo.toml'),'--target-dir',str(out),'--','-C','link-arg=-Wl,--emit-relocs'],check=True)
        row,source=extract(target,out/'release/snapshot-leaf-buffer')
        print('live comparison:',row['comparison'])
        if a.generate:
            (HERE/'records.json').write_text(json.dumps(dict(target_sha256=v.SHA,row=row),indent=2)+'\n')
            (HERE/'rebuilt.hex').write_text(source.hex()+'\n')
    records=json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_216_2234); v.check(records['target_sha256']==v.SHA,'target digest')
    print('archived comparison:',verify(target,records['row'],bytes.fromhex((HERE/'rebuilt.hex').read_text())))
if __name__=='__main__': main()
