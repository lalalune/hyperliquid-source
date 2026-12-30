"""Static HTTP poll control-flow evidence. Does not execute any target instruction."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import load_image, SHA256
from byte_progress import require

START, END, TABLE = 0x2ae1360, 0x2ae1681, 0x60408c
STATES = [0x2ae1388, 0x2ae15ed, 0x2ae15e0, 0x2ae1566]
# Entire basic blocks where they determine state/cleanup/result precedence.
CHECKS = {
    0x2ae1371: '0fb68778020000488d0d0d2db2fd486304814801c8ffe0',
    0x2ae138b: 'c6837902000001',
    0x2ae14e7: 'c6837902000000',
    0x2ae1566: '4c8da3c00000004c89e7',
    0x2ae1575: '4989c6b0034983fe0174124989d74c89e7',
    0x2ae158b: 'b0014d85ff751c8883780200004180e6014489f0',
    0x2ae1655: '80bb790200000074084889df',
    0x2ae1666: 'c68378020000024c89f7',
}
CALLS = {0x2ae13a4:0x2e70d80, 0x2ae13ba:0x2e6b8b0,
         0x2ae150d:0x2d4c6d0, 0x2ae152a:0x29f8780,
         0x2ae1570:0x2a1d950, 0x2ae1586:0x2aa9cd0,
         0x2ae1639:0x2aa9cd0, 0x2ae1661:0x2ab04c0,
         0x2ae1670:0x63f0a50}
GOT = {0x2ae15d8:(0x64df6a0,0x1680c30),
       0x2ae15e7:(0x64e1360,0x1681e80),
       0x2ae15f4:(0x64e1368,0x1681e60)}
LITERAL = b'called `Result::unwrap()` on an `Err` value'


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def read(image, va, size):
    p = image.offset(va)
    return image.blob[p:p+size]


def audit(image, replacements=None):
    replacements = replacements or {}
    def data(va, size):
        raw = read(image,va,size)
        return bytes(replacements.get(va+i,b) for i,b in enumerate(raw))
    require(image.exact_fde(START) == (START,END), 'complete FDE')
    require(START < 0x4fac710, 'owned partition')
    table = data(TABLE,16)
    require([TABLE+x for x in struct.unpack('<4i',table)] == STATES, 'state dispatch')
    for pc, expected in CHECKS.items():
        require(data(pc,len(bytes.fromhex(expected))).hex() == expected, 'state/cleanup instructions')
    for pc, dest in CALLS.items():
        code = data(pc,5)
        require(code[0] == 0xe8 and pc+5+struct.unpack_from('<i',code,1)[0] == dest,
                'direct call destination')
    for pc,(slot,dest) in GOT.items():
        code = data(pc,6)
        require(code[:2] == b'\xff\x15' and pc+6+struct.unpack_from('<i',code,2)[0] == slot,
                'indirect call slot')
        require(image.relative()[slot] == dest, 'dynamic relocation destination')
    require(data(0x605542,len(LITERAL)) == LITERAL, 'unwrap literal')
    for pc, dest in [(0x2ae15b6,0x605542),(0x2ae15c4,0x6447b18),
                     (0x2ae15e0,0x6447b00),(0x2ae15ed,0x6447b00)]:
        code=data(pc,7)
        require(code[:3] == (b'\x4c\x8d\x05' if pc==0x2ae15c4 else b'\x48\x8d\x3d'), 'lea kind')
        require(pc+7+struct.unpack_from('<i',code,3)[0] == dest, 'literal/location reference')
    locations = [image.location(a,image.relative()) for a in (0x6447b00,0x6447b18)]
    require(locations == [('node/src/node.rs',236,65),('node/src/node.rs',239,112)], 'Locations')
    return dict(start=START,end=END,body_sha256=hashlib.sha256(data(START,END-START)).hexdigest(),
                dispatch_bytes=table.hex(),state_targets=STATES,locations=locations,
                checked_instructions=CHECKS,direct_calls=CALLS,got_calls=GOT)


def controls(image):
    ranges = [(TABLE,16),(0x605542,len(LITERAL))]
    ranges += [(pc,len(bytes.fromhex(raw))) for pc,raw in CHECKS.items()]
    ranges += [(pc,5) for pc in CALLS] + [(pc,6) for pc in GOT]
    ranges += [(pc,7) for pc in (0x2ae15b6,0x2ae15c4,0x2ae15e0,0x2ae15ed)]
    addresses = sorted({a+i for a,n in ranges for i in range(n)})
    for a in addresses:
        try: audit(image,{a:read(image,a,1)[0]^1})
        except ValueError: continue
        raise ValueError(f'accepted mutation {a:#x}')
    return len(addresses)


def builds():
    command=['rustc','+1.95.0','--edition=2021','--test','-Copt-level=3',
             '-Clto=thin','-Coverflow-checks=true','-Clink-arg=-Wl,--emit-relocs','state.rs','-o','state']
    version=subprocess.check_output(command[:2]+['-V'],text=True).strip()
    require(version=='rustc 1.95.0 (59807616e 2026-04-14)','compiler')
    results=[]
    with tempfile.TemporaryDirectory() as tmp:
        for name in ('a','b'):
            path=Path(tmp)/name;path.mkdir()
            (path/'state.rs').write_bytes((HERE/'state.rs').read_bytes())
            subprocess.run(command,cwd=path,check=True)
            results.append((path/'state').read_bytes())
        require(results[0]==results[1],'two-build reproduction')
        # Only the independently authored scalar tests run, never the node.
        output=subprocess.check_output([str(path/'state'),'--test-threads=1'],text=True)
    return dict(command=command,compiler=version,elf_sha256=hashlib.sha256(results[0]).hexdigest(),
                identical_builds=2,tests=output)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--record',action='store_true');args=parser.parse_args()
    image=load_image()
    result=dict(target_sha256=SHA256,observation=audit(image),rejected_mutations=controls(image),
                projection=builds(),registered_windows=0)
    # Rust test durations vary; retain the outcome without elapsed time.
    result['projection']['tests']=result['projection']['tests'].split('finished in')[0].strip()
    raw=json.dumps(result,indent=2)+'\n'
    if args.record: (HERE/'records.json').write_text(raw)
    require(json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_216_2234)==json.loads(raw),'record drift')
    print(SHA256,hex(START),END-START,'bytes; static control-flow projection only')
    print('state targets', [hex(x) for x in STATES], 'rejected mutations',result['rejected_mutations'])
    print('two identical scalar test ELFs',result['projection']['elf_sha256'])
    print(result['projection']['tests'])
    print('No target execution, byte-window registration, or gate change.')

if __name__=='__main__': main()
