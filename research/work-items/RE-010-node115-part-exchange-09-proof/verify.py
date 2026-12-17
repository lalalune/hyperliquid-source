"""Static comparison only. Run from repository root."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("Assertions required")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
source = Path("src/node115-funding-settlement-user")
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def decode(data, va):
    ins = {i.address: i for i in decoder.disasm(data, va)}
    assert sum(i.size for i in ins.values()) == len(data)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins
    return ins


def window(elf, fde, start, end):
    # Both CIE layouts end their augmentation data in DW_EH_PE_pcrel | sdata4.
    frame = elf.get_section_by_name(".eh_frame")
    data = frame.data()
    offset = fde - frame["sh_addr"]
    size, back, delta, length = struct.unpack_from("<IIiI", data, offset)
    cie = offset + 4 - back
    assert size >= 12 and 0 <= cie < offset
    assert data[cie+4:cie+9] == bytes(4) + b'\x01'
    if data[cie+9:cie+12] == b'zR\0':
        assert data[cie+15:cie+17] == b'\x01\x1b'
    else:
        assert data[cie+9:cie+14] == b'zPLR\0'
        assert data[cie+17] == 7 and data[cie+24] == 0x1b
    assert fde + 8 + delta == start and start + length == end
    text = elf.get_section_by_name(".text")
    index = start - text["sh_addr"]
    assert 0 <= index <= text["sh_size"] - length
    elf.stream.seek(text["sh_offset"] + index)
    raw = elf.stream.read(length)
    ins = decode(raw, start)
    print(f"FDE {fde:#x} {start:#x}..{end:#x} bytes={length} instructions={len(ins)}")
    return raw, ins


def show(ins, addresses):
    for a in addresses:
        i = ins[a]
        print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def compare(left, right):
    pending = [(min(left), min(right))]
    seen = set()
    while pending:
        a, b = pending.pop()
        if (a, b) in seen:
            continue
        seen.add((a, b))
        x, y = left[a], right[b]
        if a == 0x4551e63:
            assert x.mnemonic == 'jmp' and x.operands[0].imm == 0x4551e69
            pending.append((x.operands[0].imm, b))
            continue
        assert x.mnemonic == y.mnemonic, (hex(a), x.mnemonic, y.mnemonic)
        if x.mnemonic == "nop":
            pass
        elif x.group(cs.CS_GRP_JUMP):
            pending.append((x.operands[0].imm, y.operands[0].imm))
        else:
            assert x.bytes == y.bytes, (hex(a), x.bytes.hex(), y.bytes.hex())
        if x.mnemonic not in ('ret', 'jmp'):
            pending.append((a + x.size, b + y.size))
    for side, ins in enumerate((left, right)):
        unseen = set(ins) - {p[side] for p in seen}
        assert all(ins[i].mnemonic == 'nop' for i in unseen)
    return len(seen)


def build():
    with TemporaryDirectory(dir='work') as temp:
        obj = Path(temp) / 'rates.o'
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=lib',
                        '--crate-name=node115_funding_settlement_user', '-Copt-level=3',
                        '--emit=obj', source / 'compact_rates.rs', '-o', obj], check=True)
        with obj.open('rb') as f:
            elf = ELFFile(f)
            sym = elf.get_section_by_name('.symtab')
            search, = (s for s in sym.iter_symbols() if s['st_info']['type'] == 'STT_FUNC'
                       and 'search_rate' in s.name)
            section = elf.get_section(search['st_shndx'])
            assert search['st_size'] == section['sh_size'] and search['st_value'] == 0
            calls = []
            for rel in elf.iter_sections():
                if rel['sh_type'] != 'SHT_RELA':
                    continue
                assert rel['sh_info'] != search['st_shndx']
                caller = elf.get_section(rel['sh_info'])
                if 'lookup_rate' in caller.name and caller.name.startswith('.text'):
                    for r in rel.iter_relocations():
                        if sym.get_symbol(r['r_info_sym']).name == search.name:
                            off = r['r_offset']
                            assert caller.data()[off-2:off] == b'\xff\x15'
                            assert r['r_info_type'] == 9 and r['r_addend'] == -4
                            calls.append(hex(off-2))
            assert len(calls) == 1
            print('Rust lookup_rate GOT calls to search_rate', *calls)
            return section.data()


print("RE-010 #3919", cs.__version__, elftools.__version__)
with open("artifacts/node/115/hl-node", "rb") as f:
    assert hashlib.file_digest(f, 'sha256').hexdigest() == sha
    print("Linux AMD64 #115", sha)
    elf = ELFFile(f)
    assert elf['e_machine'] == 'EM_X86_64'
    _, mapper = window(elf, 0x1225498, 0x3914040, 0x3914414)
    _, user = window(elf, 0x1297168, 0x4205370, 0x4205dde)
    raw, target = window(elf, 0xecfc58, 0x4551d60, 0x4551e81)

assert mapper[0x391419a].mnemonic == 'call' and mapper[0x391419a].op_str == '0x4205370'
show(mapper, [0x391419a])
assert [a for a, i in user.items() if i.mnemonic == 'call' and i.op_str == '0x4551d60'] == [0x42055bd, 0x4205cf2]
show(user, [0x42054b5, 0x420551f, 0x42059aa, 0x4205cae, 0x42055f5, 0x4205603, 0x4205611, 0x4205615, 0x4205617,
            0x4205d2c, 0x4205d30, 0x4205d32, 0x4205d52, 0x4205d57])
for site, stop, skip in [(0x42055b0, 0x42055f5, 0x42054f0), (0x4205ce2, 0x4205d28, 0x4205cc0)]:
    block = [a for a in user if site <= a < stop]
    show(user, block)
    branches = [user[a] for a in block if user[a].group(cs.CS_GRP_JUMP)]
    assert [(i.mnemonic, i.operands[0].imm) for i in branches] == [('jne', skip)]
show(target, [0x4551d8a, 0x4551d96, 0x4551da3, 0x4551dd7, 0x4551e00,
              0x4551e47, 0x4551e5f, 0x4551e61, 0x4551e63, 0x4551e65, 0x4551e69, 0x4551e6c])
built = build()
rust = decode(built, 0)
print('raw lengths', len(raw), len(built), 'sha256', hashlib.sha256(raw).hexdigest(), hashlib.sha256(built).hexdigest())
print('target', raw.hex())
print('rust', built.hex())
print('raw differing offsets incl tail', sum(raw[i:i+1] != built[i:i+1] for i in range(max(len(raw), len(built)))))
print('reachable instruction pairs', compare(target, rust))
for va, old, new in [(0x4551d8a, 0x76, 0x72), (0x4551e47+2, 0x47, 0x4f)]:
    corrupt = bytearray(raw)
    assert corrupt[va-0x4551d60] == old
    corrupt[va-0x4551d60] = new
    changed = decode(bytes(corrupt), 0x4551d60)
    try:
        compare(changed, rust)
    except AssertionError as e:
        print(f'rejected {va:#x} {old:02x}->{new:02x}', e)
    else:
        raise RuntimeError("accepted corruption")
