"""Offline, from repository root. Checks require normal Python assertions."""
import hashlib
import json
import re
import struct
import subprocess
import tarfile
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
sha = lambda b: hashlib.sha256(b).hexdigest()
G, S, I = 0x5ba9dc0, 0x5ba9aa0, 0x5ba8150
vendor = '/home/ubuntu/hl/code_Mainnet/z_vendor/num_cpus'
path = (vendor + '/src/linux.rs').encode()
rust = ['rustc', '+1.95.0']
pins = {
    'libc-0.2.189': '3eaf3ede3fee6db1a4c2ee091bf8a8b4dccdc6d17f656fb07896ee72867612f2',
    'num_cpus-1.17.0': '91df4bbde75afed763b708b7eee1e8e7651e02d97f6d5dd763e89367e957b23b',
}


def build(tmp):
    print(subprocess.check_output(rust + ['-V'], text=True).strip(),
          'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    for name, digest in pins.items():
        archive = next((Path.home()/'.cargo/registry/cache').glob('*/'+name+'.crate'))
        assert sha(archive.read_bytes()) == digest
        print(name, digest)
        with tarfile.open(archive) as tar:
            tar.extractall(tmp, filter='data')
    src = tmp/'num_cpus-1.17.0'
    linux = sha((src/'src/linux.rs').read_bytes())
    assert linux == '378ea174d00d560e16fda4b09fb523dda5f4c6f420e46af7d317393a39d88dd1'
    print('linux.rs', linux)
    subprocess.run(rust + ['--crate-type=rlib', '--edition=2021', '--cap-lints=allow',
                   '-O', 'libc-0.2.189/src/lib.rs', '--crate-name=libc'], cwd=tmp, check=True)
    subprocess.run(rust + ['--crate-type=lib', '--emit=obj', '-C', 'overflow-checks=yes',
                   '-O', '--extern', 'libc=liblibc.rlib', '--crate-name=num_cpus',
                   '--remap-path-prefix', f'{src}={vendor}', src/'src/lib.rs',
                   '-o', 'n.o'], cwd=tmp, check=True)


node = Path('artifacts/node/115/hl-node')
raw = node.read_bytes()
assert sha(raw) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', sha(raw))
elf = ELFFile(node.open('rb'))
text = elf.get_section_by_name('.text')
dyn = elf.get_section_by_name('.dynsym')
rels = {a: (r & 0xffffffff, r >> 32, v) for a, r, v in
        struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())}
assert raw.count(path) == 1 and raw.index(path) == 0x44af91
assert raw.index(b'z_vendor/num_cpus/') == 0x44afae
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(a, n):
    off, = elf.address_offsets(a, n)
    return raw[off:off+n]


def relative(a):
    kind, sym, v = rels[a]
    assert (kind, sym) == (8, 0)
    return v


starts = {G, S, I, 0x161a010, 0x161a2e0, 0x5cd6190}
ends = {}
with open('work/index/node-115-fde.tsv') as f:
    next(f)
    for line in f:
        a, b, _, _, rec, *_ = line.split()
        a = int(a, 16)
        if a in starts:
            rec = int(rec, 16)
            disp, size = struct.unpack('<iI', read(rec+8, 8))
            assert rec+8+disp == a and a+size == int(b, 16) and a not in ends
            ends[a] = a+size
            print('FDE', hex(rec), hex(a), size)
assert ends.keys() == starts


def decode(a):
    code = list(md.disasm(read(a, ends[a]-a), a))
    assert code[-1].address + code[-1].size == ends[a]
    return {i.address: i for i in code}


def refs(obj, section):
    table = obj.get_section_by_name('.rela'+section.name)
    syms = obj.get_section(table['sh_link'])
    for r in table.iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        dest = sym['st_shndx']
        target = obj.get_section(dest) if isinstance(dest, int) else None
        assert sym['st_value'] == 0
        yield r['r_offset'], r['r_info_type'], r['r_addend'], target, sym.name


def match(a, section, fields, body):
    src = section.data()
    assert len(src) == len(body) == ends[a]-a
    linked = bytearray(src)
    for off, dest in fields.items():
        struct.pack_into('<i', linked, off, dest-(a+off+4))
    assert linked == body, 'linked bytes'
    print(hex(a), 'object', sha(src), 'target', sha(body),
          'raw differences', sum(x != y for x, y in zip(src, body)), 'linked differences 0')


def compare(obj):
    getter, = [s for s in obj.iter_sections() if s.name.startswith('.text._ZN8num_cpus5linux12get_num_cpus')]
    census = Path('research/work-items/RE-002-node115-vendor-overflow-census')
    old = json.loads((census/'census.json').read_text())['records'][165]
    body = read(G, ends[G]-G)
    assert sha(body) == old['target_body_sha256']
    assert sha(getter.data()) == old['source_body_sha256']
    fields = [10, 21, 57, 64, 71, 84, 91, 162, 177, 302, 308]
    dests = [0x64fdfb0, 0x64fff08, 0x64fdfb0, 0x64bccc8, 0x64bcd20,
             0x64df9f0, 0x64fff08, 0x64ebfe8, 0x64ebff0, 0x64bcd08, 0x64df520]
    slots = dict(zip(fields, dests))
    code = decode(G)
    assert [i.address+i.disp_offset-G for i in code.values()
            if any(o.type == capstone.CS_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                   for o in i.operands)] == fields
    for i in code.values():
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].imm in code
    rr = list(refs(obj, getter))
    assert [(o, k, v, 4) for o, k, v, _, _ in rr] == [
        (r['offset'], r['kind'], r['addend'], r['width']) for r in old['relocations']]
    assert [r[0] for r in rr] == fields
    for off, kind, add, s, name in rr:
        t = slots[off]
        assert add == -4 and kind == (2 if s else 9)
        if off in (10, 57):
            assert '4ONCE' in s.name and s.data() == read(t, 4) == struct.pack('<I', 3)
            label = 'Once'
        elif off in (21, 91):
            bss = elf.get_section_by_name('.bss')
            assert 'CGROUPS_CPUS' in s.name and s['sh_type'] == 'SHT_NOBITS' and s['sh_size'] == 8
            assert bss['sh_addr'] <= t <= bss['sh_addr']+bss['sh_size']-8 and t not in rels
            label = 'cache'
        elif off == 64:
            assert s.data() == read(t, 40) == struct.pack('<5Q', 0, 8, 8, 0, 0)
            entries = list(refs(obj, s))
            assert [(o,k,v,relative(t+o)) for o,k,v,_,_ in entries] == [(24,1,0,S),(32,1,0,I)]
            shim, init = [r[3] for r in entries]
            assert 'vtable.shim' in shim.name and 'Once9call_once' in init.name
            label = 'vtable +24 shim +32 initializer'
        elif off in (71, 302):
            (o,k,v,strings,_), = refs(obj, s)
            assert (o,k,relative(t)) == (0,1,0x44af91)
            assert strings.data()[v:v+len(path)] == read(relative(t), len(path)) == path
            assert s.data() == read(t, 24)
            label = struct.unpack('<QII', s.data()[8:])
            assert label == (59,114,10) if off == 71 else label == (59,45,17)
        elif off in (162, 177):
            k, idx, v = rels[t]
            assert (k,v) == (6,0)
            assert dyn.get_symbol(idx).name == name == {162:'sched_getaffinity',177:'sysconf'}[off]
            label = name
        else:
            hint, addr = {84:('Once4call',0x5c87d50),308:('panic_const_add_overflow',0x1681da0)}[off]
            assert hint in name and relative(t) == addr
            label = f'{hint} candidate {addr:#x}'
        print('field', off, hex(t), label)
    match(G, getter, slots, body)
    (o,k,v,callee,_), = refs(obj, shim)
    assert (o,k,v,callee.name) == (12,4,-4,init.name)
    assert [(i.mnemonic, i.op_str) for i in decode(S).values()][-3:] == [
        ('call',hex(I)), ('pop','rax'), ('ret','')]
    adapter = read(S, ends[S]-S)
    match(S, shim, {12:I}, adapter)
    print('initializer object/target', init['sh_size'], ends[I]-I)
    corrupt = bytearray(adapter)
    corrupt[12] ^= 1
    try:
        match(S, shim, {12:I}, corrupt)
    except AssertionError as err:
        assert str(err) == 'linked bytes'
        print('rejected flipped adapter rel32 bit at +12')
    else:
        raise ValueError('corrupt adapter accepted')


with tempfile.TemporaryDirectory(dir='work') as d:
    tmp = Path(d).resolve()
    build(tmp)
    with (tmp/'n.o').open('rb') as f:
        compare(ELFFile(f))

slot, = [a for a, r in rels.items() if r == (8, 0, G)]
assert slot == 0x64e1a90
data = text.data()
base = text['sh_addr']
hits = [base+m.start() for m in re.finditer(b'\xff[\x15\x25]', data)
        if base+m.end()+4+struct.unpack_from('<i', data, m.end())[0] == slot]
assert hits == [0x161a023, 0x161a2f3, 0x5cd628d]
for a, site in zip([0x161a010, 0x161a2e0, 0x5cd6190], hits):
    code = decode(a)
    assert code[site].mnemonic == 'call'
    def ops(start, end):
        return [(i.mnemonic, i.op_str) for pc,i in code.items() if start <= pc < end]
    if site == hits[-1]:
        assert ops(site-11, site) == [('cmp','dword ptr [rbx], 1'), ('jne',hex(site)),
                                      ('mov','r12, qword ptr [rbx + 8]'), ('jmp',hex(site+9))]
        assert ops(site+6, site+9) == [('mov','r12, rax')]
        assert code[0x5cd6305].op_str == 'qword ptr [rsp + 0xf0], r12'
        assert all(capstone.x86.X86_REG_R12 not in i.regs_access()[1]
                   for pc,i in code.items() if site+9 <= pc < 0x5cd6305)
        print(hex(site), 'builder tag != 1 selects getter -> r12 -> [rsp+0xf0]')
    else:
        zero = site+0x89
        assert ops(site+6, site+11) == [('test','rax, rax'), ('je',hex(zero))]
        assert code[site+25].op_str == 'qword ptr [rsp + 0x30], rax'
        assert code[zero].mnemonic == 'lea' and zero+7+code[zero].disp == 0x94c358
        assert code[zero+14].op_str == 'esi, 0x21'
        assert read(0x94c358, 33) == b'assertion failed: num_threads > 0'
        print(hex(site), 'zero ->', hex(zero), 'num_threads assertion, nonzero -> [rsp+0x30]')
