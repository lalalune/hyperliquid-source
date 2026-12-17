"""Static #115 constructor-to-build replay. Run from the checkout root."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP, X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
import x86_115 as x

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ENTRY, BUILD, INSERT = 0x4345010, 0x5bccf90, 0x5bd51a0
PAIRS = [0x5bcc6c0, 0x5bcce70, 0x5bcc9f0, 0x5bccb10,
         0x5bccd50, 0x5bcc7b0, 0x5bccc30, 0x5bcc8d0]
if not __debug__:
    raise RuntimeError('assertions required')
img = x.load_image(expected=SHA)
rel = img.relative()
print('RE-002 #3929 #115', SHA)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def data(va, size):
    off = img.offset(va)
    return img.blob[off:off + size]


def check_static():
    inventory = json.loads((HERE.parent / 'RE-002-node115-vendor-inventory/inventory.json').read_text())
    assert inventory['target']['sha256'] == SHA
    assert {'directory': 'reth-chainspec', 'source_files': ['src/spec.rs']} in inventory['forks']
    facts = json.loads((HERE.parent / 'RE-002-build-provenance/provenance-115.json').read_text())['facts']
    fact, = [f for f in facts if f['key'] == 'crate.z_forks_dir' and f['value'] == 'reth-chainspec']
    path = 'z_forks/reth-chainspec/src/spec.rs'
    assert int(fact['evidence']['file_offset'], 16) == img.offset(0x44730b)
    assert img.blob.count(path.encode()) == 1
    for loc, line, col in [(0x64be3f8, 1220, 36), (0x64be410, 1222, 31)]:
        assert rel[loc] == 0x44730b and img.location(loc, rel) == (path, line, col)
        print(hex(loc), path, line, col)
    refs = {}
    for start in [ENTRY, *PAIRS, BUILD, INSERT]:
        _, end = img.exact_fde(start)
        ins = list(md.disasm(data(start, end-start), start))
        assert ins[-1].address + ins[-1].size == end
        nested = []
        edges = {i.address for i in ins}
        for i in ins:
            if i.mnemonic.startswith('j') and i.operands[0].type == X86_OP_IMM:
                assert i.operands[0].imm in edges or not start <= i.operands[0].imm < end
            for op in i.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    refs[i.address] = i.address + i.size + op.mem.disp
                    if i.mnemonic == 'call' and rel.get(refs[i.address]) in PAIRS + [BUILD]:
                        target = rel[refs[i.address]]
                        nested.append(target)
                        print(f'call {i.address:#x} via {refs[i.address]:#x} -> {target:#x}')
        if start in PAIRS:
            index = PAIRS.index(start)
            assert nested == ([PAIRS[index-1]] if index else [])
        print(f'FDE {start:#x}..{end:#x} instructions={len(ins)}')
    for pc, slot in [(0x4345366, 0x64ea6f8), (0x43453d0, 0x64ea700),
                     (0x5bd51d5, 0x940c50), (0x5bd51e0, 0x64be9c8),
                     (0x5bcd8c6, 0x64be3f8), (0x5bcd8e1, 0x64be410),
                     (0x5bccfe1, 0x45a5af)]:
        assert refs[pc] == slot
    assert data(0x45a5af, 5) == b'Paris'
    assert data(0x5bcd023, 4) == bytes.fromhex('4883eb05')
    assert rel[0x64ea6f8] == PAIRS[-1] and rel[0x64ea700] == BUILD
    kind, sym = [(k, s) for a, k, _, s in img.relocations() if a == 0x64df508][0]
    with x.BINARY.open('rb') as f:
        assert kind == 6 and ELFFile(f).get_section_by_name('.dynsym').get_symbol(sym).name == 'memcpy'


def fork_name(key):
    assert 0 <= key < 25
    length, = struct.unpack('<Q', data(0x940c50 + key*8, 8))
    return data(rel[0x64be9c8 + key*8], length).decode()


def trace(fill, patches=None, redirect=None):
    m = x.Machine(img, patches)
    mem = m.memory
    mem.stack[:] = bytes([fill]) * len(mem.stack)
    mem.statics.update(rel)
    mem.statics[0x64df508] = x.MARK_BASE
    if redirect:
        mem.statics.update(redirect)
    m.real = set(PAIRS) | {BUILD}
    sp = x.STACK_TOP - 0x2000
    m.regs[x.RSP], m.regs[x.RBX] = sp, sp + 0x400
    original = bytes((i + fill) % 256 for i in range(0x3b0))
    mem.put_bytes(sp + 0x80, original)
    events, entries = [], []
    # A changing marker tests propagation, without assuming any actual map representation.
    marker = original[0x380:]

    def copy(cpu):
        dst, src, n = [cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX)]
        assert n == 0x3b0
        mem.put_bytes(dst, mem.bytes_at(src, n))
        cpu.regs[x.RAX] = dst

    def insert(cpu):
        nonlocal marker
        dst, key, cond = [cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX)]
        assert mem.bytes_at(dst, 48) == marker
        tag = mem.read(cond, 8)
        assert tag in (0, 2, 4)
        offsets = (16, 24, 32, 40, 48) if tag == 0 else (8,)
        fields = [mem.read(cond + offset, 8) for offset in offsets]
        events.append((pc, key, ' '.join(map(str, [fork_name(key), tag, *fields]))))
        marker = bytes([len(events)]) * 48
        mem.put_bytes(dst, marker)

    m.calls[INSERT] = insert
    m.slots[x.MARK_BASE] = copy
    pc = 0x4345333
    for step in range(800):
        if pc == BUILD:
            break
        if pc in PAIRS:
            entries.append(pc)
        pc = m.step(x.decode(m.read_code, pc))
    assert pc == BUILD and m.regs[x.RDI] == sp + 0x440 and m.regs[x.RSI] == sp + 0xcb0
    assert mem.bytes_at(sp + 0xcb0, 0x3b0) == original[:0x380] + marker
    return entries, events


check_static()
results = []
for fill in [0x55, 0xaa]:
    entries, events = trace(fill)
    assert entries == PAIRS[::-1]
    results.append(events)
    print(f'fill={fill:#x} propagated={len(events)} prefix=896')
for pc, key, row in events:
    print(f'{pc:#x} {key:2} {row}')


def rust_replay():
    rust = ['rustc', '+1.95.0']
    print(subprocess.check_output(rust + ['-V'], text=True).strip())
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        binary = Path(tmp) / 'schedule'
        obj = Path(tmp) / 'pair.o'
        subprocess.run(rust + ['-O', HERE / 'schedule.rs', '-o', binary], check=True)
        subprocess.run(rust + ['-O', '--crate-type=lib', '--emit=obj', HERE / 'pair.rs',
                               '-o', obj], check=True)
        with obj.open('rb') as f:
            elf = ELFFile(f)
            body = elf.get_section_by_name('.text.pair').data()
            reloc = elf.get_section_by_name('.rela.text.pair')
            assert min(r['r_offset'] for r in reloc.iter_relocations()) > 4
            print('pair object relocations', reloc.num_relocations())
        a, b = img.exact_fde(0x5bcc7b0)
        native = data(a, b-a)
        mismatch = next(i for i, (u, v) in enumerate(zip(body, native)) if u != v)
        print(f'pair MISMATCH first=+{mismatch:#x} rust={len(body)} {body[:8].hex()} '
              f'target={len(native)} {native[:8].hex()}')
        assert mismatch == 1
        return subprocess.check_output([binary], text=True).splitlines()


expected = rust_replay()
assert len(expected) == 17
assert results[0] == results[1]
assert [row for _, _, row in results[0]] == expected
print('Rust matches 17/17 requests under both fills')
for label, addr, old, new, index in [('fork', 0x5bcc758, 2, 1, 1),
                                     ('timestamp', 0x4345382, 0, 1, 16)]:
    assert data(addr, 1) == bytes([old])
    changed = [row for _, _, row in trace(0x55, {addr: new})[1]]
    assert [i for i, pair in enumerate(zip(expected, changed)) if pair[0] != pair[1]] == [index]
    print(f'REJECT {label} {addr:#x} {old}->{new} row={index} {changed[index]}')
assert rel[0x64ec210] == 0x5bccc30
short = trace(0xaa, redirect={0x64ec210: 0x5bcc7b0})[1]
assert [r for _, _, r in short] == expected[:12] + expected[14:]
print('REJECT slot 0x64ec210 -> 0x5bcc7b0 lost ArrowGlacier, GrayGlacier')
