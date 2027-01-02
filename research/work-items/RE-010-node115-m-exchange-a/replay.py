"""Run at the repository root. Only the independent Rust tests are executed."""
import csv
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PAIR, ONE = 0x5b6d600, 0x5b6ddf0
RUST = ['rustc', '+1.95.0', '--edition=2024', str(P / 'events.rs')]
# displacement offset, linked destination (GOT slot for kind 9), symbol fragment
COPY = (0x64df508, 'memcpy')
GROW = (0x5963a10, 'do_reserve_and_handle')
DROP = (0x4e2aa80, 'events7release')
RESUME = (0x63f0a50, '_Unwind_Resume')
PANIC = (0x64df4c0, 'panic_in_cleanup')
sites = {
    PAIR: {182: COPY, 261: COPY, 301: GROW, 317: (0x5b1b440, 'chain..Chain'),
           325: RESUME, 331: PANIC},
    ONE: {73: COPY, 130: COPY, 164: DROP, 203: GROW, 233: DROP, 241: RESUME, 247: PANIC}
}


def digest(b):
    return hashlib.sha256(b).hexdigest()


def build(d):
    subprocess.run(RUST + ['--crate-type=cdylib', '-O', '-Coverflow-checks=yes',
                           '-Ccodegen-units=6', '-Csave-temps', '--out-dir', d], check=True)
    found = {}
    for path in sorted(Path(d).glob('events.events.*.rcgu.o')):
        elf = ELFFile(path.open('rb'))
        table = elf.get_section_by_name('.symtab')
        for s in table.iter_symbols():
            if s['st_info']['type'] != 'STT_FUNC':
                continue
            if s.name == 'append':
                va = ONE
            elif 'spec_extend' in s.name and s['st_size'] == 335:
                va = PAIR
            else:
                continue
            sec = elf.get_section(s['st_shndx'])
            assert s['st_value'] == 0 and s['st_size'] == sec.data_size and va not in found
            rels = []
            for r in elf.get_section_by_name('.rela' + sec.name).iter_relocations():
                ref = table.get_symbol(r['r_info_sym'])
                name = ref.name or elf.get_section(ref['st_shndx']).name
                off = r['r_offset']
                dest, frag = sites[va][off]
                kind = 9 if frag in ('memcpy', 'panic_in_cleanup') else 4
                assert frag in name and r['r_info_type'] == kind and r['r_addend'] == -4
                rels.append(dict(offset=off, width=4, kind=kind, addend=-4))
            assert [r['offset'] for r in rels] == list(sites[va])
            found[va] = sec.data(), rels, s.name
    assert set(found) == set(sites)
    return found


def delta(va, obj, target):
    if len(obj) != len(target):
        raise ValueError('extent')
    linked = bytearray(obj)
    for off, (dest, _) in sites[va].items():
        struct.pack_into('<i', linked, off, dest - (va + off + 4))
    return [i for i, (x, y) in enumerate(zip(linked, target)) if x != y]


def replay():
    node = Path('artifacts/node/115/hl-node')
    assert digest(node.read_bytes()) == SHA
    print('node115', SHA)
    text = ELFFile(node.open('rb')).get_section_by_name('.text')
    data, base = text.data(), text['sh_addr']
    fdes = {int(r['start_va'], 16): int(r['end_va'], 16)
            for r in csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter='\t')}
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)

    def body(a):
        return data[a-base:fdes[a]-base]

    with tempfile.TemporaryDirectory(dir='work') as d:
        subprocess.run(RUST + ['--test', '-o', d + '/tests'], check=True)
        subprocess.run([d + '/tests', '--test-threads=1'], check=True, stdout=subprocess.PIPE)
        built = build(d)
    with tempfile.TemporaryDirectory(dir='work') as d:
        assert build(d) == built
    print('Rust tests 2 passed; two independent object builds agree')
    for a, callers in [(PAIR, [0x55dea90, 0x55deb20]),
                       (ONE, [0x5554660, 0x5554e80, 0x55d6ab0, 0x55d6d60])]:
        for c in callers:
            calls = [i.address for i in decoder.disasm(body(c), c)
                     if i.mnemonic == 'call' and i.op_str == hex(a)]
            assert len(calls) == 1
            print(f'caller {c:#x} call {calls[0]:#x} -> {a:#x}')
        obj, rels, symbol = built[a]
        target = body(a)
        for buf in (obj, target):
            ins = list(decoder.disasm(buf, a))
            assert sum(i.size for i in ins) == len(buf)
            assert [i.address + i.size - a - 4 for i in ins if i.mnemonic == 'call'] == list(sites[a])
        diff = delta(a, obj, target)
        mask = {i+k for i in sites[a] for k in range(4)}
        assert not mask.intersection(diff)
        print(f'{a:#x}..{fdes[a]:#x} target={digest(target)} object={digest(obj)}')
        print('raw equal', sum(x == y for x, y in zip(obj, target)), '/', len(obj),
              'operand bytes', len(mask), 'remaining differences', diff)
        for i, (dest, frag) in sites[a].items():
            print(f'  +{i:#x} {frag} -> {dest:#x}')
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            if i in diff:
                bad[i] = obj[i]
            assert delta(a, obj, bad) != diff
        try:
            delta(a, obj, target[:-1])
        except ValueError:
            pass
        else:
            raise AssertionError('truncation accepted')
        print('mutation controls detected', len(target), 'single-byte changes and truncation')
        if a == ONE:
            assert diff
            continue
        assert not diff
        source = dict(path=str(P / 'pair.bin'), encoding='binary', offset=0,
                      length=len(obj), body_sha256=digest(obj))
        evidence = str(P / 'comparison.json')
        row = dict(id='node115-i3919-exchange-pair-5b6d600', component='exchange',
                   dependency='rust-alloc', target='node115', start=a, end=fdes[a],
                   label='Extend exchange envelopes from two chained optional outcome updates',
                   source=source, source_kind='Rust 1.95.0 Vec::extend with outcome layout stand-ins',
                   boundary_basis='Complete #115 FDE and STT_FUNC, callers 0x55dea90 and 0x55deb20',
                   target_body_sha256=digest(target), evidence=evidence,
                   relocations=dict(path=evidence, pointer=['relocations']))
        detail = dict(symbol=symbol, relocations=rels, target_sha256=SHA,
                      raw_difference_offsets=[i for i in range(len(obj)) if obj[i] != target[i]])
        for name, result in [('pair.bin', obj), ('comparison.json', detail),
                             ('candidates.json', dict(schema_version=1, windows=[row]))]:
            content = result if isinstance(result, bytes) else (json.dumps(result, indent=2)+'\n').encode()
            if sys.argv[1:] == ['--emit']:
                (P / name).write_bytes(content)
            else:
                assert (P / name).read_bytes() == content


if __name__ == '__main__':
    replay()
