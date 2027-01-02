"""Place one existing seed-201 Rust object and relate cold edges to LSDA."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO, BytesIO
import json, re
from pathlib import Path
from runpy import run_path
from struct import pack, unpack_from
from elftools.elf.elffile import ELFFile

root = Path(__file__).resolve().parents[1]
with redirect_stdout(StringIO()):
    u = run_path(str(root/'i11358-referrer-unwind-ownership/replay.py'))
lib, ins = u['lib'], u['ins']
print(lib['digest'],lib['cs'].__version__)
u['decode'](0x402ff8)
start = 0x1cde9f0
target = lib['bodies'][start]
ref = root.parent/'RE-002-node115-btree-row-maps'
record = json.loads((ref/'census.json').read_bytes())['records'][0]
if not (record['start'] == start and record['end'] == start+len(target)):
    raise AssertionError()
off = record['source_offset']
source = (ref/'bodies.bin').read_bytes()[off:off+record['bytes']]
for body,key in [(source,'source'),(target,'target')]:
    digest = sha256(body).hexdigest()
    if not (digest == record[key+'_body_sha256']):
        raise AssertionError()
    print(key,digest)
if not (len(source) == len(target) == 3308):
    raise AssertionError()
elf = lib['elf']
binary = ELFFile(BytesIO(elf))
slots = lib['slots']
imports = {}
for section in ('.rela.dyn','.rela.plt'):
    table = binary.get_section_by_name(section)
    syms = binary.get_section(table['sh_link'])
    for rel in table.iter_relocations():
        if rel['r_info_type'] in (6,7):
            imports[rel['r_offset']] = syms.get_symbol(rel['r_info_sym']).name
plt = 0x63f0a50
stub, = lib['md'].disasm(elf[plt-4096:plt-4096+6],plt)
if not (stub.mnemonic == 'jmp' and imports[plt+6+stub.disp] == '_Unwind_Resume'):
    raise AssertionError()
print('resume',stub.bytes.hex(),hex(plt+6+stub.disp))
direct = {'BTreeMap':0x2474870,'_ZN86_$LT$alloc..vec..into_iter..IntoIter':0x282b7e0,'dedup_sorted_iter':0x1c58ed0,
          'bulkpush_lib..Choice$GT$17h':0x1c5e2e0,'_Unwind_Resume':plt}
got = {'_rjem_sdallocx':0x635de30,'_rjem_malloc':0x6355830,
       '5panic':0x1680e60,'16panic_in_cleanup':0x1680cab,
       '13unwrap_failed':0x1680c10,'18handle_alloc_error':0x141e251}
data = {}
alternates = {}
for idx,message in [(0,b'len > 0'),(6,b'old_left_len >= count'),(3,b'idx < CAPACITY')]:
    raw = b'assertion failed: '+message
    candidates = [m.start() for m in re.finditer(re.escape(raw),elf)]
    print('literal candidates',idx,list(map(hex,candidates)))
    a = {0:0x5cd6a8,6:0x5cd888}.get(idx,candidates[0])
    if not (a in candidates):
        raise AssertionError()
    if idx == 3:
        if not (len(candidates) == 1):
            raise AssertionError()
    data[idx] = a
    alternates[a] = set(candidates)-{a}
    print('assertion',idx,hex(a),raw.hex(),raw)
path = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/node.rs'
for idx,line,col in [(2,367,9),(7,1538,13),(4,698,9),(5,240,77)]:
    raw = pack('<QQII',0,len(path),line,col)
    candidates = [a for a,v in slots.items() if elf[v:v+len(path)] == path
          and elf[a-8192:a-8192+24] == raw]
    print("location candidates",idx,list(map(hex,candidates)))
    a = {2:0x641fa70,7:0x641fbd8,4:0x641fae8,5:0x641fb00}[idx]
    if not (a in candidates):
        raise AssertionError()
    data[idx] = a
    alternates[a] = set(candidates)-{a}
    print('location',idx,hex(a),raw.hex(),hex(slots[a]),path.decode(),line,col)


def resolve(f):
    name = f['symbol']
    if f['kind'] == 2:
        return data[int(name.split('.')[-1])]
    if f['kind'] == 4:
        addr, = [v for k,v in direct.items() if k in name]
        return addr
    if not (f['kind'] == 9):
        raise AssertionError()
    if name in ('memcpy','memmove'):
        addr, = [a for a,v in imports.items() if name == v and 0x64df000 <= a < 0x64e0000]
        return addr
    dest, = [v for k,v in got.items() if name.endswith(k)]
    addr, = [a for a,v in slots.items() if v == dest and 0x64df000 <= a < 0x64e0000]
    return addr


placed = bytearray(source)
fields = set()
for f in record['relocations']:
    n = f['offset']
    if not (f['width'] == 4 and f['addend'] == -4 and source[n:n+4] == bytes(4)):
        raise AssertionError()
    dest = resolve(f)
    encoded = pack('<i',dest+f['addend']-(start+n))
    for other in sorted(alternates.get(dest,())):
        if not (pack('<i',other-4-start-n) != target[n:n+4]):
            raise AssertionError()
    if not (dest == f['symbol_va']):
        raise AssertionError()
    placed[n:n+4] = encoded
    if not (not fields.intersection(range(n,n+4))):
        raise AssertionError()
    fields.update(range(n,n+4))
    print(hex(start+n),f['kind'],hex(dest),slots.get(dest,imports.get(dest,'-')),
          encoded.hex(),target[n:n+4].hex(),f['symbol'][-36:])
if not (len(fields) == 156):
    raise AssertionError()
print('rejected equal-content aliases',sum(map(len,alternates.values())))
for name,body in [('original',source),('placed',placed)]:
    diff = [i for i,(x,y) in enumerate(zip(body,target,strict=True)) if x != y]
    print(name,len(body)-len(diff),sha256(body).hexdigest(),diff)
    if not (len(diff) == (150 if name == 'original' else 0)):
        raise AssertionError()
for f in record['relocations']:
    n = f['offset']
    bad = placed.copy()
    bad[n] ^= 1
    if not (bad != target and all(x == y or i in fields
                                 for i,(x,y) in enumerate(zip(bad,target,strict=True)))):
        raise AssertionError()
print('masked-only false positives',len(record['relocations']))
for a,b in [(0x1cdef07,0x1cdef3e),(0x1cdef5c,0x1cdef70),(0x1cdef90,0x1cdefa4),
            (0x1cdf006,0x1cdf018),(0x1cdf1ec,0x1cdf23a),
            (0x1cdf572,0x1cdf604),(0x1cdf686,0x1cdf6dc)]:
    lib['show'](a,b)
for branch,block,call,pad in [
        (0x1cdef15,0x1cdf5e3,0x1cdf5ed,0x1cdf698),
        (0x1cdef38,0x1cdf5f5,0x1cdf5fc,0x1cdf686),
        (0x1cdef6a,0x1cdf5b6,0x1cdf5c0,0x1cdf6af),
        (0x1cdef9e,0x1cdf58b,0x1cdf595,0x1cdf6da),
        (0x1cdf012,0x1cdf5c8,0x1cdf5db,0x1cdf69a),
        (0x1cdf1f7,0x1cdf572,0x1cdf585,0),
        (0x1cdf234,0x1cdf59d,0x1cdf5b0,0)]:
    if not (ins[branch].operands[0].imm == block and u['routes'][call] == (pad,0)):
        raise AssertionError()
    print('edge',hex(branch),hex(block),hex(call),hex(lib['destination'](ins[call])),hex(pad))

# Follow each nonzero cold pad through calls assumed to return.
def cleanup(pc):
    events = []
    args = {}
    for _ in range(20):
        i = ins[pc]
        pc += i.size
        if i.mnemonic == 'jmp':
            pc = i.operands[0].imm
        elif i.mnemonic == 'ud2':
            return events+['ud2']
        elif i.mnemonic == 'call':
            dest = lib['destination'](i)
            if dest == 0x63f0a50:
                if not (args['rdi'] == 'rbx'):
                    raise AssertionError()
                return events+['resume']
            if dest == 0x635de30:
                if not (args == {'rdi':'r15','esi':'0x3b0','edx':'edx'}):
                    raise AssertionError()
            else:
                if not (dest in (0x1c5e2e0,0x1c58ed0)):
                    raise AssertionError()
            events.append((hex(dest),args['rdi']))
            args.clear()
        else:
            if not (i.mnemonic in ('mov','lea','xor')):
                raise AssertionError()
            a,b = i.op_str.split(', ')
            if a == 'rbx':
                if not (b == 'rax'):
                    raise AssertionError()
            else:
                args[a] = b
    raise AssertionError('unterminated cold pad')


for pad,expected in [(0x1cdf698,['ud2']),(0x1cdf6da,['ud2']),
                     (0x1cdf686,[('0x635de30','r15'),'ud2']),
                     (0x1cdf69a,[('0x1c5e2e0','[rsp + 0x30]'),
                                 ('0x1c58ed0','[rsp + 0xf0]'),'resume']),
                     (0x1cdf6af,[('0x1c5e2e0','[rsp + 0x80]'),
                                 ('0x1c58ed0','[rsp + 0xf0]'),'resume'])]:
    actual = cleanup(pad)
    if not (actual == expected):
        raise AssertionError()
    print('pad',hex(pad),actual)
