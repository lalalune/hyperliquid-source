"""Offline RE-009 #3910. Run from repository root with assertions enabled."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
P = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
binary = Path('artifacts/node/115/hl-node')
def digest(b):
    return hashlib.sha256(b).hexdigest()


assert digest(binary.read_bytes()) == SHA
print('RE-009 #3910 node115', SHA, 'capstone', cs.__version__, 'elftools', elftools.__version__)
elf = ELFFile(binary.open('rb'))
sections = [s for s in elf.iter_sections() if s['sh_flags'] & 2 and s['sh_type'] != 'SHT_NOBITS']


def read(a, n):
    s, = [s for s in sections if 0 <= a-s['sh_addr'] <= s['sh_size']-n]
    elf.stream.seek(s['sh_offset'] + a-s['sh_addr'])
    return elf.stream.read(n)


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(a, b):
    seq = list(md.disasm(b, a))
    assert sum(i.size for i in seq) == len(b)
    return seq


index = {}
with open('work/index/node-115-fde.tsv') as f:
    for r in csv.DictReader(f, delimiter='\t'):
        index[int(r['start_va'], 16)] = r
windows = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
covered = {(w['start'], w['end']) for w in windows if w['target'] == 'node115'}
with (P.parent/'RE-009-node115-storage-mapped-inventory/inventory.tsv').open() as f:
    mapped = {(int(r['start'],16), int(r['end'],16)) for r in csv.DictReader(f, delimiter='\t')}
for name, rows in [('mapped', mapped), ('exact registered extents, any owner', mapped & covered),
                   ('without exact extent', mapped - covered)]:
    print(name, len(rows), sum(b-a for a,b in rows))


def body(a):
    # The selected CIEs use signed PC-relative 32-bit initial locations.
    row = index[a]
    addr = int(row['fde_va'],16)
    _, back, pc, size = struct.unpack('<IIiI', read(addr,16))
    cie = addr+4-back
    assert cie == int(row['cie_va'],16) and addr+8+pc == a
    assert a+size == int(row['end_va'],16) and row['section'] == '.text'
    if row['lsda_va']:
        assert cie == 0x103d604 and read(addr+16,1) == b'\x04'
        assert addr+17+struct.unpack('<i', read(addr+17,4))[0] == int(row['lsda_va'],16)
    return read(a,size)


def lsda(data):
    assert data[:3] == b'\xff\xff\x01'
    pos = 3

    def leb():
        nonlocal pos
        n = shift = 0
        while True:
            byte = data[pos]
            pos += 1
            n |= (byte & 127) << shift
            if byte < 128:
                return n
            shift += 7
    length = leb()
    end = pos+length
    pads = {}
    while pos < end:
        start, span, pad, action = leb(), leb(), leb(), leb()
        assert not action
        if pad:
            pads[start, start+span] = pad
    assert pos == end
    return pads


slots = {}
for section in ['.rela.dyn', '.rela.plt']:
    rela = elf.get_section_by_name(section)
    symbols = elf.get_section(rela['sh_link'])
    for offset, info, addend in struct.iter_unpack('<QQq', rela.data()):
        if info == 8:
            slots[offset] = addend
        elif info & 0xffffffff in (6,7) and not addend:
            slots[offset] = symbols.get_symbol(info >> 32).name


def dest(i):
    if i.operands[0].type == cs.CS_OP_IMM:
        return i.operands[0].imm
    assert i.operands[0].mem.base == cs.x86.X86_REG_RIP
    return slots[i.address+i.size+i.disp]


assert dest(decode(0x63f0a50, read(0x63f0a50,6))[0]) == '_Unwind_Resume'
bindings = {'_rjem_malloc':0x6355830, 'memcpy':'memcpy', '_rjem_sdallocx':0x635de30,
            'handle_error':0x141e264, 'concat':0x3d9e820,
            'drop_in_place':0x3d54580, '_Unwind_Resume':0x63f0a50}


def relocations(obj, section):
    rela = obj.get_section_by_name('.rela'+section)
    symtab = obj.get_section(rela['sh_link'])
    out = {}
    for r in rela.iter_relocations():
        sym = symtab.get_symbol(r['r_info_sym'])
        name = sym.name or obj.get_section(sym['st_shndx']).name
        role, = [k for k in bindings if k in name]
        assert r['r_addend'] == -4 and r['r_info_type'] in (4,9)
        out[r['r_offset']] = (role,r['r_info_type'])
    return out


def compare(obj, section, a, data, short=False, drop=False):
    src = obj.get_section_by_name(section).data()
    rel = relocations(obj,section)
    source = decode(0,src)
    target = decode(a,data)
    assert len(source) == len(target), 'decode'
    # Compare in target order. The negative length error block moves
    # from out of line to the fallthrough of an inverted sign test.
    if not drop:
        branch, = [i for i in source if i.mnemonic == 'js']
        k = source.index(branch)+1
        j = next(n for n,i in enumerate(source) if i.address == dest(branch))
        assert [i.mnemonic for i in source[j:j+3]] == ['xor','mov','call']
        source[k:k] = [source.pop(j) for _ in range(3)]
    link = {i.address:t.address for i,t in zip(source,target)}
    assert len(link) == len(target)
    # Check all fallthroughs too. handle_error and _Unwind_Resume diverge.
    raw = calls = 0
    for i,t in zip(source,target):
        raw += i.bytes == t.bytes
        if (i.mnemonic not in ('js','jmp','ret','ud2') and
                not (i.mnemonic == 'call' and dest(t) in (0x141e264,0x63f0a50))):
            assert link[i.address+i.size] == t.address+t.size
        if i.mnemonic == 'call' or (drop and i.mnemonic == 'jmp'):
            role,kind = rel.pop(i.address+i.size-4)
            assert i.bytes[:-4] == t.bytes[:-4] and i.size == (5 if kind == 4 else 6)
            assert dest(t) == bindings[role], 'callee'
            calls += 1
        elif i.mnemonic == 'js':
            assert t.mnemonic == 'jns' and dest(t) == link[i.address+i.size]
            assert t.address+t.size == link[dest(i)]
        elif i.mnemonic.startswith('j'):
            assert i.mnemonic == t.mnemonic and link[dest(i)] == dest(t), 'branch'
        elif short and i.mnemonic in ('mov','movups'):
            swapped = i.op_str.replace('r12','TMP').replace('r13','r12').replace('TMP','r13')
            assert (i.mnemonic,swapped) == (t.mnemonic,t.op_str), 'operand'
        else:
            assert i.bytes == t.bytes, 'instruction'
    assert not rel
    if not drop:
        pads = lsda(obj.get_section_by_name('.gcc_except_table'+section[5:]).data())
        tpads = lsda(read(int(index[a]['lsda_va'],16),40))
        def cleanup(table, pc):
            return next((p for (lo,hi),p in table.items() if lo <= pc < hi),None)
        for i,t in zip(source,target):
            if i.mnemonic == 'call':
                pad = cleanup(pads,i.address)
                assert (link[pad]-a if pad else None) == cleanup(tpads,t.address-a)
        assert len(tpads) == len(pads) == 2
    print(hex(a), 'target/object',len(data),len(src),'instructions',len(source),
          'identical encodings after pairing',raw,'bound transfers',calls,
          'object sha256',digest(src))


def rebuild():
    rust = ['rustc','+1.95.0']
    print(subprocess.check_output(rust+['-V'],text=True).strip())
    with tempfile.TemporaryDirectory(dir='work') as d:
        output = Path(d)/'key.o'
        subprocess.run(rust+['-O','-C','overflow-checks=yes','-C','lto=fat','--emit','obj',
                             str(P/'key.rs'),'-o',str(output)], check=True)
        obj = ELFFile(output.open('rb'))
        for name, a in [('short_key',0x3d48020),('long_key',0x3d47d20)]:
            data = body(a)
            compare(obj,'.text.'+name,a,data,name=='short_key')
            bad = bytearray(data)
            if name == 'long_key':
                # Redirect concat to a valid, different FDE of the same binary.
                struct.pack_into('<i',bad,0x3d47e21-a,0x3d54580-0x3d47e25)
                reason = 'callee'
            else:
                # Alter the suffix allocation size, preserving instruction length.
                bad[0x3d48076-a] ^= 1
                reason = 'operand'
            try:
                compare(obj,'.text.'+name,a,bad,name=='short_key')
            except AssertionError as err:
                assert str(err) == reason, str(err)
                print('rejected corrupt',name,reason)
            else:
                raise AssertionError('accepted mutation')
        section, = [s.name for s in obj.iter_sections() if s.name.startswith('.text.')
                    and 'drop_in_place' in s.name and 'Vec' in s.name and '$u20$2' in s.name]
        compare(obj,section,0x3d54580,body(0x3d54580),drop=True)
        test = Path(d)/'tests'
        subprocess.run(rust+['--test',str(P/'key.rs'),'-o',str(test)],check=True)
        assert '2 passed' in subprocess.check_output([test],text=True)
        print('wire_order + frozen_keys passed (258 rows, empty and conditional Es prefix)')


assert digest((P.parent/"RE-011-storage-read-115/key-vectors.tsv").read_bytes()) == \
    "23d1923efba6ab90a388b23b7a0989d8cb9072ce36ec75110fef354d267e636b"
rebuild()


def calls(a):
    data = body(a)
    insns = decode(a,data)
    boundaries = {i.address for i in insns}
    for i in insns:
        if i.mnemonic.startswith('j') and i.operands[0].type == cs.CS_OP_IMM:
            assert dest(i) in boundaries or not a <= dest(i) < a+len(data)
    return {i.address:dest(i) for i in insns if i.mnemonic == 'call' and
            (i.operands[0].type == cs.CS_OP_IMM or 'rip' in i.op_str)}


def registered(a, name):
    w, = [w for w in windows if w['target']=='node115' and w['start']==a and name in w['label']]
    assert w['relocation_qualified'] and digest(read(a,w['end']-a)) == w['target_body_sha256']
    print(hex(a), w['component'], name)


for va, role in [(0x6355830,'_rjem_malloc'),(0x635de30,'_rjem_sdallocx'),
                 (0x141e264,'handle_error'),(0x3d54580,'drop_in_place'),
                 (0x3d9e820,'concatenation'),(0x43bd910,'reserve'),(0x1681da0,'overflow_panic'),
                 (0x5d34a00,'writebatch_create'),(0x5d34ac0,'writebatch_delete'),
                 (0x5d34a40,'writebatch_count'),(0x5d3a910,'writebatch_destroy'),
                 (0x5d34d60,'writeoptions_create'),(0x5d34da0,'writeoptions_destroy'),
                 (0x5d34410,'rocksdb_write'),(0x5d34e40,'get_pinned'),
                 (0x5d35050,'pinnableslice_value'),(0x5d35010,'pinnableslice_destroy')]:
    registered(va,role)
assert list(calls(0x3d9e820).values()) == [
    0x141e264,0x6355830,0x43bd910,'memcpy',0x1681da0,0x141e264,0x635de30,0x63f0a50]
for caller,site,wrapper,key,branch,empty in [
        (0x3c27a20,0x3c27b78,0x3d4c6a0,0x3d47d20,0x3d4c745,0x3d4c775),
        (0x3c27ba0,0x3c27ce8,0x3d4c310,0x3d48020,0x3d4c3c8,0x3d4c3f8),
        (0x3c27d10,0x3c27ee9,0x3d4c440,0x3d47d20,0x3d4c603,0x3d4c630)]:
    assert calls(caller)[site] == wrapper
    edges = calls(wrapper)
    path = [0x5d34a00,key,0x3d9e820,0x5d34ac0,0x5d34a40,0x3d5eba0,0x5d3a910]
    assert [v for k,v in edges.items() if v in path][:7] == path
    test,jump = decode(branch-2,read(branch-2,4))
    assert (test.mnemonic,test.op_str,jump.mnemonic,dest(jump)) == ('test','eax, eax','je',empty)
    assert edges[branch-8] == 0x5d34a40 and edges[empty+3] == 0x5d3a910
    assert any(branch < pc < empty and v == 0x3d5eba0 for pc,v in edges.items())
    assert 0x3d54580 in edges.values()
    print(hex(site),'->',hex(wrapper),'key',hex(key),'count zero ->',hex(empty))
batch = {i.address:i for i in decode(0x3d4c440,body(0x3d4c440))}
assert batch[0x3d4c4a0].op_str == 'rax, [r15 + 0x60]'
assert batch[0x3d4c4b4].op_str == 'rcx, 2' and dest(batch[0x3d4c4b8]) == 0x3d4c5dd
assert dest(batch[0x3d4c5d8]) == 0x3d4c4a0
assert calls(0x3d4c440)[0x3d4c5f3] == 0x3d56240
writer = calls(0x3d5eba0)
assert [writer[a] for a in (0x3d5ebb7,0x3d5ebe0,0x3d5ec99,0x3d5eca2)] == [
    0x5d34d60,0x5d34410,0x5d3a910,0x5d34da0]
assert calls(0x3d5e960)[0x3d5e9d0] == 0x5d34e40
for reader,key,decoder in [(0x3d48700,0x3d47d20,0x3d48180),(0x3d48970,0x3d48020,0x3d48330)]:
    chain = [key,0x3d9e820,0x3d5e960,0x5d35050,decoder,0x5d35010]
    assert [v for v in calls(reader).values() if v in chain][:6] == chain
    print('read',hex(reader),'key',hex(key),'decoder',hex(decoder))
for a in (0x3d47d20,0x3d48020,0x3d48700,0x3d48970,0x3d5e960,0x3d5eba0,0x3d56240):
    extent = (a,a+len(body(a)))
    print(hex(a),len(body(a)),'mapped',extent in mapped,'registered',extent in covered)
