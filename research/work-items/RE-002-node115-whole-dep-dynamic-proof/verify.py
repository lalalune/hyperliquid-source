"""RE-002 #3929. Static only. Never load or run either ELF."""
import hashlib
import io
import json
import platform
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
raw = Path('artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(raw).hexdigest() == SHA
target = ELFFile(io.BytesIO(raw))


def needed(e):
    return [t.needed for t in e.get_section_by_name('.dynamic').iter_tags('DT_NEEDED')]


def symbols(e):
    return list(e.get_section_by_name('.dynsym').iter_symbols())


libs = needed(target)
syms = symbols(target)
providers = [Path('/lib/x86_64-linux-gnu') / name for name in libs]
sysroot = subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True).strip()
lld = Path(sysroot) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'


def build(paths, insert=284, shift=0):
    # Only undefined names, order, binding and TLS class enter the references.
    span = target.get_section_by_name('.tbss')['sh_size']
    assert span == 0x660
    lines = ['.section .tbss,"awT",@nobits', f'.zero {32+shift}',
             'cell: .zero 8', 'next_cell: .zero 8', f'.zero {span-48-shift}', '.text']
    export = syms[-1].name
    for i, s in enumerate(syms[1:-1], 1):
        if i == insert:
            lines.append(f'.weak {export}')
        assert s['st_shndx'] == 'SHN_UNDEF'
        if s.name == '__tls_get_addr':
            lines += ['.globl __tls_get_addr']
            for cell in ('cell', 'next_cell'):
                lines += [f'data16 leaq {cell}@TLSGD(%rip), %rdi', '.value 0x6666',
                          'rex64 call __tls_get_addr@PLT', 'ret']
            continue
        directive = '.weak' if s['st_info']['bind'] == 'STB_WEAK' else '.globl'
        kind = 'GOTTPOFF' if s['st_info']['type'] == 'STT_TLS' else 'GOTPCREL'
        lines += [f'{directive} {s.name}', f'mov {s.name}@{kind}(%rip), %rax']
    lines += [f'.weak {export}', f'.type {export},@function', f'{export}:', 'ret']
    with TemporaryDirectory(dir='work') as d:
        obj, out = Path(d) / 'refs.o', Path(d) / 'probe'
        subprocess.run(['as', '--64', '-o', obj], input='\n'.join(lines)+'\n', text=True, check=True)
        unlinked = ELFFile(io.BytesIO(obj.read_bytes()))
        rel = unlinked.get_section_by_name('.rela.text')
        calls = [(r['r_offset'], r['r_info_type']) for r in rel.iter_relocations()
                 if r['r_info_type'] in (19, 4)]
        assert calls == [(459, 19), (467, 4), (476, 19), (484, 4)], calls
        subprocess.run([lld, '-flavor', 'gnu', '-pie', '-z', 'now', '--hash-style=gnu',
                        '--export-dynamic-symbol='+export, '-e', '0', '-o', out, obj, *paths], check=True)
        return ELFFile(io.BytesIO(out.read_bytes()))


def data(e, name):
    return e.get_section_by_name(name).data()


def attribution(e):
    versions = {a['vna_other']: (v.name, a.name, a['vna_flags'])
                for v, aux in e.get_section_by_name('.gnu.version_r').iter_versions()
                for a in aux}
    versym = e.get_section_by_name('.gnu.version')
    result = {}
    for i, s in enumerate(symbols(e)[1:-1], 1):
        k = versym.get_symbol(i)['ndx']
        if k in ('VER_NDX_GLOBAL', 'VER_NDX_LOCAL'):
            assert s['st_info']['bind'] == 'STB_WEAK'
            result[s.name] = ('unassigned', '-', None)
        else:
            result[s.name] = versions[k]
    return result


def integration():
    owners = attribution(target)
    assert len(owners) == 508
    slots = defaultdict(list)
    counts = defaultdict(Counter)
    for section in ['.rela.dyn', '.rela.plt']:
        for r in target.get_section_by_name(section).iter_relocations():
            i = r['r_info_sym']
            if i:
                name = syms[i].name
                slots[name].append(r['r_offset'])
                counts[owners[name][0]][r['r_info_type']] += 1
    assert slots.keys() ^ owners.keys() == {'__tls_get_addr'}
    print('no relocation', '__tls_get_addr', owners['__tls_get_addr'])
    print('provider imports weak R64 GLOB_DAT JUMP_SLOT TPOFF64')
    for lib in libs + ['unassigned']:
        group = [s for s in syms[1:-1] if owners[s.name][0] == lib]
        print(lib, len(group), sum(s['st_info']['bind'] == 'STB_WEAK' for s in group),
              *(counts[lib][k] for k in (1, 6, 7, 18)))
        assert set(counts[lib]) <= {1, 6, 7, 18}
    print('unassigned', *[s for s, row in owners.items() if row[0] == 'unassigned'])
    for s in syms[1:-1]:
        if owners[s.name][1] == 'GLIBC_2.39':
            print(s.name, s['st_info']['bind'], owners[s.name], *map(hex, slots[s.name]))
    return slots


def decode_frame(address, start, size):
    eh = target.get_section_by_name('.eh_frame')
    cfi = CallFrameInfo(io.BytesIO(eh.data()), eh['sh_size'], eh['sh_addr'],
                        DWARFStructs(True, 32, 8), for_eh_frame=True)
    frame = cfi._parse_entry_at(address - eh['sh_addr'])
    assert isinstance(frame, FDE)
    assert (frame['initial_location'], frame['address_range']) == (start, size)
    text = target.get_section_by_name('.text')
    offset = start - text['sh_addr']
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    ins = {i.address: i for i in cs.disasm(text.data()[offset:offset+size], start)}
    assert sum(i.size for i in ins.values()) == size
    return ins


def witness(slots):
    ins = decode_frame(0xfe1a58, 0x5c87510, 209)
    for va in [0x5c87589, 0x5c87591, 0x5c87599, 0x5c875ab]:
        i = ins[va]
        print(hex(va), i.bytes.hex(), i.mnemonic, i.op_str)
    check, branch, call = (ins[k] for k in (0x5c87589, 0x5c87591, 0x5c87599))
    assert check.mnemonic == 'cmp' and check.operands[1].imm == 0
    assert branch.mnemonic == 'je' and branch.operands[0].imm == 0x5c875ab
    assert [i.mnemonic for va, i in ins.items() if branch.address < va <= call.address] == [
        'mov', 'mov', 'call']
    for i in [check, call]:
        assert i.operands[0].mem.base == capstone.x86.X86_REG_RIP
        assert [i.address + i.size + i.disp] == slots['pidfd_getpid']


def provenance():
    prior = json.loads((HERE.parent / 'RE-002-build-provenance/provenance-115.json').read_text())
    inv = json.loads((HERE.parent / 'RE-002-node115-vendor-inventory/inventory.json').read_text())
    assert prior['sha256'] == inv['target']['sha256'] == SHA
    facts = {f['key']: f['value'] for f in prior['facts']}
    assert facts['dynamic.needed'] == libs
    assert facts['dynamic.bind_now'] and next(target.get_section_by_name('.dynamic').iter_tags('DT_FLAGS'))['d_val'] & 8
    for key, prefix in [('forks', 'z_forks'), ('vendored', 'z_vendor')]:
        names = {row['directory'] for row in inv[key]}
        assert all(f'{prefix}/{n}/'.encode() in raw for n in names)
        print(prefix, len(names))
    assert inv['lld'].encode() in data(target, '.comment')
    print(subprocess.check_output([lld, '-flavor', 'gnu', '--version'], text=True).strip())
    print(subprocess.check_output(['as', '--version'], text=True).splitlines()[0])
    print(subprocess.check_output(['dpkg-query', '-W', 'libc6:amd64', 'libgcc-s1:amd64',
                                   'libstdc++6:amd64', 'libssl3t64:amd64'], text=True).strip())
    for p in providers:
        print(hashlib.sha256(p.read_bytes()).hexdigest(), p.name)


def compare():
    probe = build(providers)
    assert probe.stream.getvalue() == build(providers).stream.getvalue()
    print('two equal probes', hashlib.sha256(probe.stream.getvalue()).hexdigest())
    linked = data(probe, '.text')[455:489]
    assert linked == bytes.fromhex((HERE / 'accessors.hex').read_text())
    moved = data(build(providers, shift=8), '.text')[455:489]
    assert not probe.get_section_by_name('.rela.plt')
    refs = probe.get_section_by_name('.rela.dyn')
    assert all(r['r_info_sym'] != 66 for r in refs.iter_relocations())
    assert symbols(probe)[66].name == '__tls_get_addr'
    print('TLSGD/PLT32 pairs at 459/467 and 476/484, linked resolver relocations 0')
    for addr, start, pos in [(0xcb1904, 0x150bfd0, 0), (0xcb1918, 0x150bff0, 17),
                             (0xd95288, 0x2dd6ac0, 0)]:
        body = decode_frame(addr, start, 17)
        assert [i.mnemonic for i in body.values()] == ['mov', 'lea', 'ret']
        expected = b''.join(i.bytes for i in body.values())
        assert linked[pos:pos+17] == expected != moved[pos:pos+17]
        print(hex(start), 'match', expected.hex(), 'shifted', moved[pos:pos+17].hex())
    assert needed(probe) == libs and attribution(probe) == attribution(target)
    sections = ['.dynsym', '.gnu.version', '.gnu.version_r', '.gnu.hash', '.dynstr']
    def distances(e):
        out = []
        for n in sections:
            a, b = data(target, n), data(e, n)
            assert len(a) == len(b)
            out.append(sum(x != y for x, y in zip(a, b)))
        return out

    print('mismatches', *sections)
    print('ordered', *distances(probe))
    assert distances(probe) == [6, 0, 0, 0, 0]
    for n in sections:
        a, b = data(target, n), data(probe, n)
        if n == '.dynsym':
            print('last row target/probe', a[-24:].hex(), b[-24:].hex())
            a, b = a[:-24], b[:-24]
        assert a == b
        print(n, hex(target.get_section_by_name(n)['sh_addr']), len(b), hashlib.sha256(b).hexdigest())
    late = build(providers, None)
    print('late export', *distances(late))
    assert distances(late)[-1] == 6517
    swapped = providers.copy()
    swapped[4], swapped[5] = swapped[5], swapped[4]
    wrong = build(swapped)
    print('libc before libm', *distances(wrong))
    assert distances(wrong)[2] == 107

    # Change the version index in an actual linked ELF, leaving its string intact.
    bad = bytearray(probe.stream.getvalue())
    index = next(i for i, s in enumerate(syms) if s.name == 'SSL_CTX_free')
    pos = probe.get_section_by_name('.gnu.version')['sh_offset'] + 2 * index
    assert bad[pos] == 6
    bad[pos] = 7
    damaged = ELFFile(io.BytesIO(bad))
    before, after = attribution(target), attribution(damaged)
    assert [s for s in before if before[s] != after[s]] == ['SSL_CTX_free']
    assert before['SSL_CTX_free'][1] == after['SSL_CTX_free'][1]
    print('rejected SSL_CTX_free', before['SSL_CTX_free'], '->', after['SSL_CTX_free'])


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    print('python3 research/work-items/RE-002-node115-whole-dep-dynamic-proof/verify.py')
    print('RE-002 #3929 Linux x86-64 node #115', SHA)
    print('Python', platform.python_version(), 'elftools', elftools.__version__, 'capstone', capstone.__version__)
    provenance()
    witness(integration())
    compare()
