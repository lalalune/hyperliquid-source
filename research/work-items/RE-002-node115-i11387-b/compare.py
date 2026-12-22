from collections import Counter
from hashlib import sha256
import csv
import capstone as cs
from struct import pack
from sys import argv

from elftools.elf.elffile import ELFFile

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
names = ['SSL_ctrl', 'SSL_get0_param', 'X509_VERIFY_PARAM_set_hostflags',
         'X509_VERIFY_PARAM_set1_host', 'X509_VERIFY_PARAM_set1_ip']


def read(path):
    with open(path, 'rb') as f:
        digest = sha256(f.read()).hexdigest()
        elf = ELFFile(f)
        assert elf['e_machine'] == 'EM_X86_64'
        section = elf.get_section_by_name
        libs = [t.needed for t in section('.dynamic').iter_tags('DT_NEEDED')]
        versions = {v['vna_other']: (provider.name, v.name)
                    for provider, vs in section('.gnu.version_r').iter_versions()
                    for v in vs}
        symbols = section('.dynsym')
        indices = section('.gnu.version')
        imports = {}
        slots = {}
        for rel in (section('.rela.dyn'), section('.rela.plt')):
            if rel is None:
                continue
            for r in rel.iter_relocations():
                i = r['r_info_sym']
                if not i:
                    continue
                s = symbols.get_symbol(i)
                if s['st_shndx'] != 'SHN_UNDEF':
                    continue
                key = indices.get_symbol(i)['ndx']
                provider, version = versions.get(key, ('-', str(key)))
                row = (provider, version, s.name, s['st_info']['bind'],
                       s['st_info']['type'], r['r_info_type'], r['r_addend'])
                imports[row] = imports.get(row, 0) + 1
                if s.name in names:
                    slots[r['r_offset']] = s.name
        print(path, digest, 'NEEDED', *libs)
        print('relocations', sum(imports.values()), 'distinct', len(imports),
              'provider/version pairs', len({r[:2] for r in imports if r[0] != '-'}))
        print('verneed', len(versions), 'without named relocation',
              sorted(set(versions.values()) - {r[:2] for r in imports}))
        return digest, libs, Counter(imports), slots, set(versions.values())


def differences(target, build):
    for label, delta in [('missing', target-build), ('extra', build-target)]:
        print(label, sum(delta.values()), sorted(Counter(r[0] for r in delta.elements()).items()))
        for row, n in sorted(delta.items()):
            print(label, n, *row)

def calls(blob, start, slots):
    instructions = list(cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(blob, start))
    assert sum(i.size for i in instructions) == len(blob)
    found = {}
    for k, ins in enumerate(instructions):
        if ins.bytes[:2] != b'\xff\x15':
            continue
        slot = ins.address + 6 + int.from_bytes(ins.bytes[2:], 'little', signed=True)
        if slot in slots:
            name = slots[slot]
            assert name not in found, 'duplicate call'
            found[name] = (ins.address, slot, instructions[max(0,k-6):k])
    return found


def check(found, verbose=True):
    assert set(found) == set(names), 'call set'
    for name in names:
        va, slot, before = found[name]
        context = [i.mnemonic + ' ' + i.op_str for i in before]
        if verbose:
            print(hex(va), hex(slot), name, ' | '.join(context))
        if name == names[0]:
            assert 'mov esi, 0x37' in context and 'xor edx, edx' in context, 'SNI'
        if name == names[2]:
            assert 'mov esi, 4' in context, 'flags'
        if name == names[4]:
            assert 'mov edx, 0x10' in context, 'length'
    assert found[names[1]][0] < found[names[2]][0] < min(found[n][0] for n in names[3:])


def body(path, slots, original):
    with open(path, 'rb') as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name('.text')
        if original:
            with open('work/index/node-115-fde.tsv') as index:
                ranges = [(int(r['start_va'],16), int(r['end_va'],16))
                          for r in csv.DictReader(index, delimiter='\t')
                          if r['start_va'] in ('0x5bab7f0','0x5bac020')]
            assert len(ranges) == 2
        else:
            sym, = elf.get_section_by_name('.symtab').get_symbol_by_name('configure_peer115')
            ranges = [(sym['st_value'], sym['st_value']+sym['st_size'])]
        found = {}
        for start, end in ranges:
            print('range', hex(start), hex(end))
            f.seek(text['sh_offset'] + start - text['sh_addr'])
            blob = f.read(end-start)
            found.update(calls(blob, start, slots))
        check(found)
        if original:
            return
        va, slot, prev = found[names[2]]
        flag = next(i for i in prev if i.op_str == 'esi, 4')
        for reason, offset, data in [
                ('flags', flag.address+1, pack('<I', 0)),
                ('call set', va+2, pack('<i', found[names[3]][1]-va-6))]:
            changed = bytearray(blob)
            changed[offset-start:offset-start+len(data)] = data
            try:
                check(calls(bytes(changed), start, slots), False)
            except AssertionError as exc:
                assert str(exc) == ('duplicate call' if reason == 'call set' else reason)
                print('rejected', reason, str(exc))
            else:
                raise AssertionError('mutant accepted')


target, base, linked = argv[1:]
digest, libs, wanted, tslots, requirements = read(target)
assert digest == TARGET
_, oldlibs, old, _, before = read(base)
_, newlibs, new, nslots, after = read(linked)
assert len(libs) == len(newlibs) == 7 and set(libs) == set(newlibs)
assert set(libs)-set(oldlibs) == {'libcrypto.so.3','libssl.so.3'}
expected = Counter({r:n for r,n in wanted.items() if r[2] in names})
assert len(expected) == 5 and new-old == expected and not old-new
for row in sorted(expected):
    print('added', *row)
body(target, tslots, True)
body(linked, nslots, False)
print('new requirements', sorted(after-before))
print('remaining missing requirements', sorted(requirements-after))
print('extra requirements', sorted(after-requirements))
differences(wanted, new)
