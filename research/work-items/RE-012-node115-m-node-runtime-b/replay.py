"""Static #115 checkpoint closure vtable comparison. Run from repository root."""
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
TARGET = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TABLE = 0x64aa7a8
DROP, ENTRY = 0x562abd0, 0x561fed0
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, path):
        self.file = path.open('rb')
        self.elf = ELFFile(self.file)
        self.rel = {}
        for offset, info, value in struct.iter_unpack('<QQq', self.elf.get_section_by_name('.rela.dyn').data()):
            if info == 8:
                self.rel[offset] = value

    def read(self, va, length, section='.text'):
        s = self.elf.get_section_by_name(section)
        delta = va - s['sh_addr']
        assert 0 <= delta <= s['sh_size'] - length
        self.file.seek(s['sh_offset'] + delta)
        return self.file.read(length)

    def table(self, va):
        raw = self.read(va, 32, '.data.rel.ro')
        slots = {i: self.rel[va+i] for i in range(32) if va+i in self.rel}
        assert list(slots) == [0, 24]
        return raw, tuple(slots.values())

    def calls(self, va, length):
        return [self.rel[i.address+i.size+i.disp] for i in md.disasm(self.read(va, length), va)
                if i.mnemonic == 'call' and i.operands[0].mem.base == X86_REG_RIP][:2]


def object_table(out):
    found = []
    for path in out.glob('deps/hl-*node*.o'):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            for sec in elf.iter_sections():
                if not sec.name.startswith('.rela.data.rel.ro'):
                    continue
                syms = elf.get_section(sec['sh_link'])
                refs = []
                for r in sec.iter_relocations():
                    sym = syms.get_symbol(r['r_info_sym'])
                    name = sym.name or elf.get_section(sym['st_shndx']).name
                    refs.append((r['r_offset'], r['r_info_type'], r['r_addend'], name.removeprefix('.text.')))
                if refs and 'spawn_checkpoint_upload' in refs[0][-1]:
                    assert [r[:3] for r in refs] == [(0, 1, 0), (24, 1, 0)]
                    assert 'drop_in_place' in refs[0][-1] and 'vtable.shim' in refs[1][-1]
                    found.append((elf.get_section(sec['sh_info']).data(), [r[-1] for r in refs]))
    assert len(found) == 1
    return found[0]


def compare(out):
    assert digest(TARGET.read_bytes()) == SHA
    target, linked = Image(TARGET), Image(out/'hl')
    raw, names = object_table(out)
    symbols = {s.name: (s['st_value'], s['st_size']) for s in
               linked.elf.get_section_by_name('.symtab').iter_symbols()}
    pointers = tuple(symbols[n][0] for n in names)
    tables = [v for v, dest in linked.rel.items() if dest == pointers[0]
              and linked.rel.get(v+24) == pointers[1]]
    assert len(tables) == 1
    assert linked.table(tables[0]) == (raw, pointers)
    assert struct.unpack('<4Q', raw) == (0, 80, 8, 0)
    print('node115', SHA)
    print('ET_REL R_X86_64_64 +0,+24 -> PIE', hex(tables[0]), *map(hex, pointers))
    print('table', hex(TABLE), raw.hex(), 'RELATIVE', hex(DROP), hex(ENTRY))
    fdes = {}
    for line in Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        start, end = line.split()[:2]
        fdes[int(start, 16)] = int(end, 16)
    owner = 0x5614960
    xrefs = [i.address for i in md.disasm(target.read(owner, fdes[owner]-owner), owner)
             if i.mnemonic == 'lea' and i.operands[1].mem.base == X86_REG_RIP
             and i.address+i.size+i.disp == TABLE]
    assert xrefs == [0x5614ccf]
    print('owner', hex(owner), hex(fdes[owner]), 'lea', hex(xrefs[0]))
    def accepts(data, pair):
        return data == raw and pair == (DROP, ENTRY)
    assert accepts(*target.table(TABLE))
    for va in (TABLE-32, TABLE+32, TABLE-64):
        other, pair = target.table(va)
        assert not accepts(other, pair)
        for k in range(2):
            changed = [DROP, ENTRY]
            changed[k] = pair[k]
            assert not accepts(raw, tuple(changed))
        print('reject table and both isolated slot substitutions', hex(va), *map(hex, pair))
    assert not accepts(raw, (ENTRY, DROP))
    assert not accepts(raw[:8]+bytes(8)+raw[16:], (DROP, ENTRY))
    print('reject swapped pointers and zero size')


    hooks, worker = linked.calls(pointers[1], 419)
    assert target.calls(ENTRY, 419) == [0x4d99160, 0x4d98f80]
    print('entry edges', hex(hooks), hex(worker), '-> 0x4d99160 0x4d98f80')
    reference = json.loads((P.parent/'RE-012-node115-node-checkpoint-worker/compiled.json').read_text(encoding="utf-8"))
    for key, src, dst in zip(('drop', 'entry', 'hooks', 'worker'),
                             (*pointers, hooks, worker), (DROP, ENTRY, 0x4d99160, 0x4d98f80)):
        size = fdes[dst] - dst
        assert (src, size) in symbols.values()
        old = reference[key]
        body = bytes.fromhex(old['body'])
        assert len(body) == size
        def normalize(data):
            data = bytearray(data)
            for r in old['relocations']:
                off = r['offset']
                data[off:off+r['width']] = bytes(r['width'])
            return bytes(data)
        a, b = linked.read(src, size), target.read(dst, size)
        print(key, hex(dst), size, 'raw equal', sum(x == y for x,y in zip(a,b)),
              'normalized', digest(normalize(a)), digest(normalize(b)))
        assert normalize(a) == normalize(b) == normalize(body)
        assert normalize(bytes([b[0]^1])+b[1:]) != normalize(a)
    print('reject four body mutations')
    return raw



def candidate(raw):
    base = P.relative_to(Path.cwd()).as_posix()
    sha = digest(raw)
    return dict(schema_version=1, windows=[], data_windows=[dict(
        id='node115-checkpoint-upload-thread-vtable-64aa7a8', target='node115',
        component='node-runtime', label='Checkpoint upload thread FnOnce vtable (0x64aa7a8)',
        section='.data.rel.ro', address=TABLE, size=len(raw), target_body_sha256=sha,
        source=dict(path=base+'/table.bin', encoding='binary', offset=0, length=len(raw),
                    body_sha256=sha),
        source_kind='rustc 1.95.0 ThinLTO checkpoint worker probe with sized free ABI model',
        boundary_basis='Complete 32-byte rustc object section, drop/size/align/FnOnce, two RELATIVE pointers and spawn LEA',
        evidence=base+'/records.json',
        relocations=dict(path=base+'/records.json', pointer=['relocations']))])


def outputs(raw):
    records = dict(target_sha256=SHA, address=TABLE, xref=0x5614ccf,
                   relocations=[dict(offset=i, width=8, kind=8, addend=a)
                                for i, a in [(0, DROP), (24, ENTRY)]])
    def encode(obj):
        return (json.dumps(obj, indent=2)+'\n').encode()
    return {'table.bin': raw, 'records.json': encode(records), 'candidate.json': encode(candidate(raw))}


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Assertions required')
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        subprocess.run(['bash', P/'build.sh', tmp], check=True)
        raw = compare(Path(tmp)/'target/release')
        for name, data in outputs(raw).items():
            assert (P/name).read_bytes() == data, name
