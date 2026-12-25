"""Offline, from repository root. Compare a stream of ELF expressions, never edit code."""
import glob
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

BASE = 0x3c0f670
PEER = 0x3c06980
WORK = Path("work/r35")
PACKET = Path(__file__).resolve().parent
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(a, n):
    for seg in loads:
        i = a - seg['p_vaddr']
        if 0 <= i <= seg['p_filesz'] - n:
            j = seg['p_offset'] + i
            return image[j:j+n]
    raise ValueError(hex(a))


def frame(a):
    at, size = frames[a]
    length, back, delta, span, aug = struct.unpack('<IIiIB', read(at, 17))
    cie = at + 4 - back
    require(read(cie + 4, 13) == bytes.fromhex('00000000017a5200017810011b')
            and length >= 13 and not aug and at + 8 + delta == a and span == size,
            "FDE or pcrel sdata4 CIE")
    return read(a, span)


def decode(a, body):
    ins = list(md.disasm(body, a))
    starts = {i.address for i in ins}
    require(sum(i.size for i in ins) == len(body), "incomplete decode")
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts,
                    "branch outside instruction boundaries")
    return ins


def rip(i):
    require(i.operands[-1].mem.base == X86_REG_RIP, "expected RIP")
    return i.address + i.size + i.disp


def show(i):
    print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')


def location(a):
    n, line, col = struct.unpack('<QII', read(a + 8, 16))
    path = read(relative[a], n)
    print(f'Location {a:x} file={relative[a]:x} ...{path[-19:].decode()}:{line}:{col}')
    return path, line, col


def check_map(loc):
    path, line, col = loc
    require(path.endswith(b'/indexmap/src/map.rs') and (line, col) == (762, 26), "map location")


def peers():
    ins = decode(PEER, frame(PEER))
    direct, bounds = [], []
    for j, i in enumerate(ins):
        if i.mnemonic != 'call':
            continue
        if i.operands[0].type == cs.CS_OP_IMM:
            show(i)
            direct.append(i.operands[0].imm)
        elif i.operands[0].type == cs.CS_OP_MEM:
            bounds.append((j, rip(i)))
    h, first, again, second = direct
    require(h == again and first != second, "peer call pairs")
    # The last two calls share one GOT slot. Each block starts with a Location LEA.
    (_, got), (_, other) = bounds[-2:]
    require(got == other and got in relative, "bounds GOT")
    locs = []
    for j, _ in bounds[-2:]:
        lea = next(i for i in reversed(ins[:j]) if i.mnemonic == 'lea' and i.disp)
        show(lea)
        show(ins[j])
        locs.append(rip(lea))
    slot, index = locs
    require(location(slot) == (b'l1/src/spot_meta.rs', 590, 25), "slot location")
    check_map(location(index))
    print(f'panic GOT {got:x} -> {relative[got]:x}')
    # Disjoint registered foundation bodies anchor the hash and panic roles.
    require(sha(frame(h)) == '3ab9c627e5c5e740530a61aa5514067dd3dbccfcdb54b76e8fd1eb087ac9eb69',
            "foundation IndexMap hash")
    require(sha(frame(relative[got])) == '227002bf18fe9ea4b27d659dabdfb57c2955b49007936198510e40007033c84d',
            "foundation panic_bounds_check")
    return h, (first, second), slot, index, got


def relocs(section):
    table = obj.get_section_by_name('.rela' + section.name)
    symbols = obj.get_section(table['sh_link'])
    for r in table.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        idx = sym['st_shndx']
        dest = obj.get_section(idx) if isinstance(idx, int) else None
        yield r['r_offset'], r['r_info_type'], r['r_addend'], sym.name, dest


def lookup(section, addresses):
    data = section.data()
    print('lookup hex', data.hex())
    fields = set()
    for off, kind, add, sym, dest in relocs(section):
        print(f'  +{off:x} type={kind} A={add} {sym or dest.name}')
        require(kind in (2, 9) and add == -4, "lookup relocation")
        fields.update(range(off, off+4))
    errors = []
    for a in addresses:
        target = frame(a)
        require(len(data) == len(target), "lookup extent")
        errors.append(sum(x != y and j not in fields
                          for j, (x, y) in enumerate(zip(data, target))))
    print('lookup', sha(data), 'masked', len(fields), 'peer nonrel mismatches', errors)
    require(sorted(errors) == [0, 20], "lookup discrimination")
    return addresses[errors.index(0)]


def predict(section, roles):
    h, pair, slot, index, got = roles
    data = section.data()
    print('compiler hex', data.hex())
    pos = 0
    parts, references = [], []
    for off, kind, add, name, dest in relocs(section):
        require(pos <= off and add == -4 and data[off:off+4] == bytes(4), "RELA field")
        if kind == 4 and '12get_index_of17' in dest.name:
            addr = lookup(dest, pair)
        elif kind == 4 and 'IndexMap' in dest.name and '4hash17' in dest.name:
            addr = h
            if not references:
                print('local hash hex', dest.data().hex())
                for o, k, a, sym, dep in relocs(dest):
                    print(f'  +{o:x} type={k} A={a} {sym or dep.name}')
            print('hash extents local/peer', dest.data_size, len(frame(h)))
        elif kind == 9 and name.endswith('panic_bounds_check'):
            addr = got
        elif kind == 2 and dest.data_size == 24:
            n, line, col = struct.unpack('<QII', dest.data()[8:])
            [(p, k, a, _, strings)] = relocs(dest)
            require((p, k) == (0, 1), "Location file relocation")
            path = strings.data()[a:a+n]
            if path == b'src/main.rs' and (line, col) == (66, 26):
                addr = slot
            else:
                require(path.endswith(b'/indexmap-2.10.0/src/map.rs') and
                        (line, col) == (762, 26), "unexpected source location")
                addr = index
        else:
            raise ValueError('unbound relocation')
        field = struct.pack('<i', addr + add - (BASE + off))
        print(f'+{off:03x} type={kind} A={add} {name or dest.name} S={addr:x} {field.hex()}')
        parts.extend((data[pos:off], field))
        references.append(addr)
        pos = off + 4
    parts.append(data[pos:])
    require(references == [h, pair[0], h, pair[1], slot, got, index, got, index, got],
            "unexpected call or location assignment")
    return b''.join(parts)


def compare(expected, observed):
    require(expected == observed, "body differs")


image = Path('artifacts/node/115/hl-node').read_bytes()
require(sha(image) == DIGEST, "target digest")
print('node115', DIGEST)
elf = ELFFile(open('artifacts/node/115/hl-node', 'rb'))
loads = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
rela = elf.get_section_by_name('.rela.dyn')
relative = {a: v for a, k, v in struct.iter_unpack('<QQq', rela.data()) if k == 8}
frames = {}
for line in Path('work/index/node-115-fde.tsv').read_text().splitlines():
    if line.startswith('0x'):
        start, end, size, sec, record, *_ = line.split()
        if sec == '.text':
            frames[int(start, 16)] = int(record, 16), int(size)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print('capstone', cs.__version__)
roles = peers()
print(subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip())
subprocess.run(['cargo', '+1.95.0', 'rustc', '-j2', '--manifest-path',
                'src/node115-risk-book-status/Cargo.toml', '--offline', '--locked',
                '--release', '--target-dir', str(WORK), '-q', '--', '--emit=obj'], check=True)
[name] = glob.glob(str(WORK / 'release/deps/risk_book_status-*.o'))
obj = ELFFile(open(name, 'rb'))
[symbol] = [s for s in obj.get_section_by_name('.symtab').iter_symbols()
            if 'risk_book_status6status17' in s.name and s['st_info']['type'] == 'STT_FUNC']
section = obj.get_section(symbol['st_shndx'])
require(symbol['st_value'] == 0 and symbol['st_size'] == section.data_size, "function extent")
predicted = predict(section, roles)
print('prediction', sha(predicted), predicted.hex())
target = frame(BASE)
compare(predicted, target)
for i in decode(BASE, target):
    if i.mnemonic in ('call', 'jae', 'seta', 'sbb', 'jb'):
        show(i)
wave = PACKET.parent / 'RE-007-i3916-risk-relocations-wave1/placed.bin'
prior = wave.read_bytes()[14837:14837+462]
require(sha(prior) == 'e1f61b4e2d2e1214d2cf035cac93fbb0c5b08cfb66eb13f04598f5cbd8d6406f', "wave1")
for label, data in [('object', section.data()), ('wave1', prior), ('prediction', predicted)]:
    print(label, sum(x == y for x, y in zip(data, target)), '/', len(target))
try:
    check_map(location(roles[2]))  # wrong, but well-formed, peer Location
except ValueError:
    print('rejected slot Location substituted for map Location')
else:
    raise ValueError('accepted wrong source anchor')
try:
    compare(predicted, target[:-1])
except ValueError:
    print('rejected truncated FDE body')
else:
    raise ValueError('accepted truncation')
