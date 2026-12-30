"""Follow the actual storage codegen edge to the checkpoint sorter."""
import json
from pathlib import Path
import sys
import capstone

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parents[1] / 'RE-009-node115-db-shard-guards'))
from verify import Object, SHA256, at, load_image, require, sha

im = load_image()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
print('Linux x86-64 #115', SHA256, sys.version.split()[0], capstone.__version__)
start = 0x436cb90
for a, end, digest, ranges in [
    (0x38c51f0, 0x38c56e4, '9746fa874dd89ce40af6a18511af67984172e094bb41851fa823f36e77d03902',
     [(0x38c5259,0x38c526a),(0x38c55e0,0x38c5606),(0x38c564c,0x38c5668)]),
    (0x37c1330, 0x37c1473, '76b37100a2e25f0d97935fcb2802afdb94445e7eeef9ccc700fee71704b0afdc',
     [(0x37c1341,0x37c137f),(0x37c13cc,0x37c1440)]),
    (start, 0x436cc42, '3c15a485980b0fea3917dc4c08ae8e0dc64e3d2326905c7394bb3d576959c15f',
     [(start,0x436cc42)])]:
    b = at(im,a,end-a)
    require(im.exact_fde(a) == (a,end) and sha(b) == digest, 'extent or digest')
    print(hex(a), hex(end), digest)
    ins = list(md.disasm(b,a))
    require(sum(i.size for i in ins) == len(b), 'decode')
    for i in ins:
        if any(lo <= i.address < hi for lo,hi in ranges):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
require(im.relative()[0x64e9268] == 0x36f2690, 'large dispatch')
require(at(im,0x38c55f9,5) == b'\xe8'+(start-0x38c55fe).to_bytes(4,'little'), 'call')

def extract(path):
    obj = Object(Path(path).read_bytes())
    caller, = [s for s in obj.functions if '24checkpoint_removal_paths17' in s]
    edge, = [e for e in obj.edges(caller) if 'insertion_sort_shift_left' in e[3][0]]
    off,k,add,(label,sec,pos) = edge
    require(obj.functions[caller][1][off-1] == 0xe8 and (k,add,pos) == (4,-4,0), 'call relocation')
    name,body,refs = obj.functions[sec]
    require(name == label and not refs and not list(obj.edges(sec)), 'raw FUNC')
    print('caller', caller, 'edge', off,k,add, label)
    return name, body

first, second = map(extract,sys.argv[1:])
require(first == second, 'build drift')
label, body = first
require(body == b, 'raw comparison')
for j in range(len(body)):
    bad = bytearray(body)
    bad[j] ^= 1
    require(bad != b, 'mutant')
print('raw match twice, rejected byte changes',len(body))
record = dict(target_sha256=SHA256, address=hex(start), size=len(body), label=label,
              offset=0, dependency='rust-core', source='compiler.hex',
              source_sha256=sha(body), target_body_sha256=sha(b), raw_match=True, masks=[])
for file, data in [('compiler.hex',body.hex()),('body.json',json.dumps(record,indent=2))]:
    dest = q/file
    if not dest.exists():
        dest.write_text(data+'\n', encoding="utf-8")
    require(dest.read_text(encoding="utf-8")==data+'\n','artifact drift')
