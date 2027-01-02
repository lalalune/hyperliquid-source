"""Static, unbased Linux x86-64 node #115 comparison. Run via replay.sh."""
import csv
import re
from hashlib import sha256
from pathlib import Path
from struct import unpack_from, iter_unpack, pack
import sys
import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
node = Path("artifacts/node/115/hl-node")
blob = node.read_bytes()
digest = lambda b: sha256(b).hexdigest()
assert digest(blob) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print("node115", digest(blob), "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(node.open('rb'))
obj = ELFFile(open(sys.argv[1], 'rb'))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
text = elf.get_section_by_name('.text')
code = text.data()
base = text['sh_addr']
for name in ['.eh_frame', '.rodata']:
    sec = elf.get_section_by_name(name)
    assert sec['sh_offset'] == sec['sh_addr']


def unique(items):
    x, = items
    return x


def decode(data, va):
    if not data:
        raise ValueError("decode requires non-empty data")
    ins = list(md.disasm(data, va))
    assert sum(i.size for i in ins) == len(data)
    boundary = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM
            assert i.operands[0].imm in boundary
    return ins


root, word = 0x298f160, 0x2a00700
callers = {0x2986c90: 0x2986efd, 0x2987130: 0x298737d,
           0x29875e0: 0x29877f5, 0x2987a00: 0x2987c3d}
sizes = dict(zip(callers, [1184, 1196, 1046, 1166]))
sizes.update({root: 706, word: 681, 0x1681da0: 25, 0x1681e40: 25})
sizes.update({0x29af7e0: 224, 0x4f0da40: 224, 0x29fcd50: 428, 0x29fd310: 368})
bodies, cfg = {}, {}
# The index locates the raw entry. Check both CIE forms and signed PC-relative ranges.
with open('work/index/node-115-fde.tsv') as f:
    for row in csv.DictReader(f, delimiter='\t'):
        a = int(row['start_va'], 16)
        if a not in sizes:
            continue
        q = int(row['fde_va'], 16)
        ln, back, delta, size = unpack_from('<IIiI', blob, q)
        cie = q + 4 - back
        assert ln >= 13 and cie == int(row['cie_va'], 16)
        assert blob[cie+4:cie+8] == bytes(4)
        if a in callers:
            assert blob[cie+8:cie+19] == b'\x01zPLR\0\x01\x78\x10\x07\x9b'
            assert blob[cie+23:cie+25] == b'\x1b\x1b'
            assert blob[q+16] == 4 and q+17+unpack_from('<i',blob,q+17)[0] == int(row['lsda_va'],16)
        else:
            assert blob[cie+8:cie+17] == b'\x01zR\0\x01\x78\x10\x01\x1b'
        assert q+8+delta == a and size == sizes[a] and a+size == int(row['end_va'],16)
        assert a not in bodies
        bodies[a] = code[a-base:a-base+size]
        cfg[a] = decode(bodies[a], a)
        print('FDE', hex(q), hex(a), size, len(cfg[a]), digest(bodies[a]))
assert bodies.keys() == sizes.keys()
for a, site in callers.items():
    assert a+sizes[a] <= root
    ins = cfg[a]
    k = unique(k for k,i in enumerate(ins) if i.mnemonic == 'call' and i.op_str == hex(root))
    assert ins[k].address == site
    off = 112 if a == 0x29875e0 else 64
    assert ins[k-2].mnemonic == 'lea' and ins[k-2].op_str == f'rdi, [rsp + {off:#x}]'
    assert ins[k+1].mnemonic == 'movzx' and ins[k+1].op_str.endswith(f'byte ptr [rsp + {off+64:#x}]')
    print('caller', hex(site), 'output', off, 'flag', off+64)


# Caller A consumes the same result before enforcing list length.
a_ins = {i.address: (i.mnemonic, i.op_str) for i in cfg[0x2986c90]}
assert a_ins[0x2986ef8] == ('mov','rsi, qword ptr [rsp + 0x18]')
assert a_ins[0x2986f19] == ('cmp','cl, 2')
assert a_ins[0x2986f1c] == ('je','0x29870e0')
assert a_ins[0x2986f6b] == ('add','rax, rbx')
assert a_ins[0x2986f74] == ('cmp','rax, r12')
assert a_ins[0x2986f7c] == ('jne','0x29870cf')
print('caller A tag 2 -> 0x29870e0, length mismatch -> 0x29870cf')


def rip(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address+i.size+i.disp


def data_at(addr, n):
    offset = unique(elf.address_offsets(addr,n))
    return blob[offset:offset+n]


# Resolve imports and local GOT slots independently of both decoder displacements.
dyn = elf.get_section_by_name('.dynsym')
path = b'/home/ubuntu/hl/code_Mainnet/z_vendor/ruint/src/bytes.rs'
pathva = blob.index(path)
assert blob.count(path) == 1
slots, locations = {}, {}
for addr, info, add in iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
    if info & 0xffffffff == 6 and dyn.get_symbol(info>>32).name == 'memcpy':
        assert 'memcpy' not in slots and add == 0
        slots['memcpy'] = addr
    if info == 8 and add in (0x1681da0,0x1681e40):
        op = 'add' if add == 0x1681da0 else 'sub'
        msg = b'attempt to ' + (b'add' if op=='add' else b'subtract') + b' with overflow'
        lea = unique(i for i in cfg[add] if i.mnemonic == 'lea')
        assert data_at(rip(lea),len(msg)) == msg
        if elf.get_section_by_name('.got')['sh_addr'] <= addr < elf.get_section_by_name('.got')['sh_addr'] + elf.get_section_by_name('.got')['sh_size']:
            assert op not in slots
            slots[op] = addr
    if info == 8 and add == pathva:
        n,line,col = unpack_from('<QII',data_at(addr+8,16))
        if n == len(path) and line in (257,259) and col == 13:
            locations.setdefault(line, []).append(addr)

# Separate disjoint FDEs reference the format and string records around the
# bytes.rs pair, and the two copies of the following LockId literal.
def anchor(entry, site):
    i = unique(i for i in cfg[entry] if i.address == site)
    assert i.mnemonic == 'lea'
    return rip(i)


before = anchor(0x29fcd50, 0x29fceef)
after = anchor(0x29fd310, 0x29fd473)
print('ruint anchors', hex(before), hex(after), locations)
assert before + 4*24 == after
loc = {line: unique(x for x in xs if before < x < after)
       for line,xs in locations.items()}
assert loc == {257: before+24, 259: before+48}
message = b'invalid bool value, must be 0 or 1'
starts = []
for owner in (0x29af7e0,0x4f0da40):
    lock = anchor(owner, owner+0x22)
    assert data_at(lock,6) == b'LockId'
    starts.append(lock-len(message))
    assert data_at(starts[-1],len(message)) == message
assert len(set(starts)) == blob.count(message) == 2
msgva = min(zip((0x29af7e0,0x4f0da40), starts), key=lambda x: abs(root-x[0]))[1]
print('diagnostics', *map(hex,starts),'local', hex(msgva))
symbols = obj.get_section_by_name('.symtab')
word_sym = unique(s for s in symbols.iter_symbols() if 'ruint7support9alloy_rlp' in s.name and '6decode' in s.name)
pair_sym = unique(s for s in symbols.iter_symbols() if 'reader4pair' in s.name)
word_sec = obj.get_section(word_sym['st_shndx'])


def relocations(sec):
    rel = obj.get_section_by_name('.rela'+sec.name)
    assert obj.get_section(rel['sh_info']).name == sec.name
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        name = sym.name
        if not name:
            assert sym['st_info']['type'] == 'STT_SECTION'
            name = obj.get_section(sym['st_shndx']).name
        yield r['r_offset'], r['r_info_type'], r['r_addend'], name


def resolve(kind, name):
    if kind == 4:
        assert name == word_sec.name
        return word
    if kind == 9:
        if name == 'memcpy':
            return slots[name]
        op = unique(op for op in ['add','sub'] if name.endswith('panic_const_'+op+'_overflow'))
        return slots[op]
    assert kind == 2
    sec = obj.get_section_by_name(name)
    if name.startswith('.rodata.'):
        assert sec.data() == message
        return msgva
    assert name.startswith('.data.rel.ro.')
    zero,n,line,col = unpack_from('<QQII',sec.data())
    assert zero == 0 and col == 13 and len(sec.data()) == 24
    off,k,add,source = unique(relocations(sec))
    assert (off,k,add) == (0,1,0)
    source_bytes = obj.get_section_by_name(source).data()[add:add+n]
    assert source_bytes.endswith(b'/ruint-1.21.1/src/bytes.rs')
    print('location',name,off,'R_X86_64_64',add,source,line,col,'vendor path',hex(pathva))
    return loc[line]


def place(data, records, va):
    result = bytearray(data)
    for off,_,add,_,dest in records:
        assert result[off:off+4] == bytes(4)
        result[off:off+4] = pack('<i', dest+add-(va+off))
    return bytes(result)


def compare(data, records, va, expected):
    if place(data,records,va) != expected:
        raise ValueError('placed body differs')


def reject(data, records, va, expected, label):
    try:
        compare(data,records,va,expected)
    except ValueError:
        print('rejected',hex(va),label)
        return
    raise AssertionError('accepted '+label)


for va,sym in [(word,word_sym),(root,pair_sym)]:
    sec = obj.get_section(sym['st_shndx'])
    raw = sec.data()
    assert sym['st_value'] == 0 and sym['st_size'] == len(raw) == sizes[va]
    assert len(decode(raw,0)) == len(cfg[va])
    print('unplaced',sym.name,len(raw),digest(raw),raw.hex())
    records = []
    for off,kind,add,name in relocations(sec):
        assert add == -4
        dest = resolve(kind,name)
        records.append((off,kind,add,name,dest))
        print(hex(off),{4:'R_X86_64_PLT32',2:'R_X86_64_PC32',9:'R_X86_64_GOTPCREL'}[kind],
              add,name,hex(dest))
    assert [x[1] for x in records] == ([9,2,9,2,9] if va==word else [4,4,9,2])
    if va == word:
        # Locate every candidate without using either scalar call displacement.
        prefix = raw[:records[0][0]]
        print('scalar prefix occurrences',code.count(prefix))
        hits = [m.start() for m in re.finditer(re.escape(prefix),code)]
        print('scalar candidates', [hex(base+i) for i in hits])
        assert len(hits) == 4
        assert unique(base+i for i in hits
                      if place(raw,records,base+i) == code[i:i+len(raw)]) == va
    compare(raw,records,va,bodies[va])
    print('exact',hex(va),len(raw),digest(place(raw,records,va)))
    bad = bytearray(raw)
    bad[0] ^= 1
    reject(bad,records,va,bodies[va],'changed compiler opcode')
    alternate = records.copy()
    alternate[-1] = (*records[-1][:-1], starts[1] if va==root else slots['sub'])
    reject(raw,alternate,va,bodies[va],'wrong diagnostic copy' if va==root else 'wrong overflow slot')
assert [i.address for i in cfg[root] if i.mnemonic=='call' and i.op_str==hex(word)] == [0x298f1c1,0x298f1e7]
print('PASS 706 root + 681 dependency, 9 ELF relocations, zero masked bytes')
