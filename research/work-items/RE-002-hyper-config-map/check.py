"""Verify Hyper Config displacements, metadata and references without linking."""
from pathlib import Path
import json
import struct
import re
import subprocess
import sys

from elftools.elf.elffile import ELFFile

sys.path[:0] = ['tools', 'research/work-items/RE-002-clap-width-013']
from byte_progress import compare, digest
from compare import relocations
from elf_index import sections
from fde_extents import eh_frame_records

HERE = Path(__file__).resolve().parent
VA = 0x2e7d610
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
node = Path('artifacts/node/115/hl-node').read_bytes()
assert digest(node) == SHA
secs = {s['name']: s for s in sections(node)}
frames = {r['start']: r for r in eh_frame_records(node)[1]}


def read(addr, n, section=None):
    for sec in ([secs[section]] if section else secs.values()):
        delta = addr - sec['address']
        if 0 <= delta <= sec['size'] - n:
            p = sec['offset'] + delta
            return node[p:p+n]
    raise ValueError(hex(addr))


rd = secs['.rela.dyn']
slots = {a: v for a, k, v in struct.iter_unpack('<QQq', read(rd['address'], rd['size'], '.rela.dyn')) if k == 8}
frame = frames[VA]
assert frame['end'] == VA + 964 and frame['lsda'] is None
target = read(VA, 964, '.text')
eh = frame['fde']
cfi = read(eh, int.from_bytes(read(eh, 4), 'little')+4, '.eh_frame')
assert cfi[16] == 0
assert target[43:47] == bytes.fromhex('807e7000')


def constant(elf, name):
    sec = elf.get_section_by_name(name)
    if sec is not None:
        return sec.data()
    sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
    raw = elf.get_section(sym['st_shndx']).data()
    start = sym['st_value']
    return raw[start:start+sym['st_size']]


def text(elf, sym):
    sec = elf.get_section(sym['st_shndx'])
    assert sym['st_info']['type'] == 'STT_FUNC' and sec['sh_flags'] & 4
    assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
    rel = list(relocations(elf, sec.name)) if elf.get_section_by_name('.rela'+sec.name) else []
    return sec.name, sec.data(), rel


def inspect(elf, sym):
    name, body, rels = text(elf, sym)
    assert len(body) == 964 and len(rels) == 37
    f, = [r for r in relocations(elf, '.eh_frame') if r['symbol'] == name]
    pos = f['offset']
    obj = elf.get_section_by_name('.eh_frame').data()
    assert struct.unpack_from('<I', obj, pos+4)[0] == len(body) and obj[pos+8] == 0
    ins = obj[pos+9:pos-4+struct.unpack_from('<I', obj, pos-8)[0]]
    assert cfi[17:].rstrip(b'\0') == ins.rstrip(b'\0')
    report = dict(symbol=sym.name, source_body_sha256=digest(body), object_cfi=ins.hex(),
                  relocations=rels, **compare(body, target, rels))
    for r in rels:
        i, k, label = r['offset'], r['kind'], r['symbol']
        assert k in (2, 4, 9) and body[i:i+4] == bytes(4)
        base = VA + i + struct.unpack_from('<i', target, i)[0] - r['addend']
        r['symbol_base_or_slot'] = hex(base)
        dest = slots[base] if k == 9 else base
        if k == 9:
            r['relative'] = hex(dest)
        if i == 23:
            assert 'MAX_LEVEL' in label and read(dest, 8) == (5).to_bytes(8, 'little')
            r['initial_level'] = 5
        elif k in (4, 9) or label.startswith('.text.'):
            r['callee_end'] = frames[dest]['end']
        elif '__CALLSITE' in label:
            assert dest == 0x64f2ce0 and slots[dest] == 0x645a180
            assert read(dest, 24) == constant(elf, label)
            mr, = relocations(elf, label)
            meta = constant(elf, mr['symbol'])
            at = slots[dest]
            line = int.from_bytes(read(at+12, 4), 'little')
            assert slots[at+64] == dest and line == 287
            event = read(slots[at+16], 55).decode()
            assert event == 'event z_forks/hyper-fork/src/client/connect/http.rs:287'
            assert read(slots[at+32], 28) == b'hyper::client::connect::http'
            report['tracing'] = dict(metadata=hex(at), event=event,
                                     object_line=int.from_bytes(meta[12:16], 'little'))
        elif i == 901:
            path = read(slots[dest], 45).decode()
            assert path == 'z_forks/hyper-fork/src/client/connect/http.rs'
            assert struct.unpack('<QII', read(dest+8, 16)) == (45, 287, 5)
            assert slots[0x645a180+96] != slots[dest] and read(slots[0x645a180+96], 45) == path.encode()
            loc = constant(elf, label)
            assert struct.unpack_from('<II', loc, 16) == (report['tracing']['object_line'], 5)
            r.update(path=path, line=287, column=5)
        elif i == 794:
            val = constant(elf, label)
            assert len(val) == 32 and read(dest, 32) == val
            method, = relocations(elf, label)
            assert method['offset'] == 24 and method['kind'] == 1
            r.update(vtable_method=method['symbol'], method_va=hex(slots[dest+24]))
            assert slots[dest+24] in frames
        else:
            val = constant(elf, label)
            assert val and read(dest, len(val), '.rodata') == val
            r['constant_hex'] = val.hex()
    return body, report


def build(folder, prefix):
    hits = []
    for obj in sorted(Path('work', folder, 'release/deps').glob(prefix+'-*.hyper*.hyper.*.rcgu.o.rcgu.o')):
        with obj.open('rb') as fp:
            elf = ELFFile(fp)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym.name.startswith('_ZN5hyper6client7connect4http13get_host_port17h') and sym['st_size']:
                    hits.append(inspect(elf, sym))
    hit, = hits
    return hit


def helper_checks(folder, prefix, report):
    need = {}
    for r in report['relocations']:
        if 'callee_end' in r:
            dest = int(r.get('relative', r['symbol_base_or_slot']), 16)
            need[r['symbol'].removeprefix('.text.')] = dest
        if 'vtable_method' in r:
            need[r['vtable_method']] = int(r['method_va'], 16)
    found = {}
    for obj in sorted(Path('work', folder, 'release/deps').glob(prefix+'-*.rcgu.o.rcgu.o')):
        if not any(t in obj.name for t in ('.http.', '.tracing_core.', '.hyper.', '.tracing.')):
            continue
        with obj.open('rb') as fp:
            elf = ELFFile(fp)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if not sym['st_size'] or sym.name not in need:
                    continue
                _, body, rels = text(elf, sym)
                a = need[sym.name]
                n = frames[a]['end'] - a
                target_body = read(a, n, '.text')
                result = dict(start=a, target_size=n, source_size=len(body), symbol=sym.name,
                              target_sha256=digest(target_body), source_sha256=digest(body), relocations=rels)
                if n == len(body):
                    for r in rels:
                        if r['kind'] == 19:
                            assert a == 0x5d004c0 and r['offset'] == 34
                            r['relaxation'] = 'tlsgd-gd-le'
                    result.update(compare(body, target_body, rels))
                assert found.setdefault(sym.name, result) == result
    return [found.get(s, dict(symbol=s, start=a, checked=False)) for s, a in need.items()]


def check_layout(ver, variant):
    # Compile a separate offset_of! check from the verbatim type declaration.
    base = Path('work') / f'hcfg{ver[-2:]}{variant}'
    source = (base/f'hyper-{ver}/src/client/connect/http.rs').read_text(encoding="utf-8")
    declaration = re.search(r'struct Config \{.*?\n\}', source, re.S)[0]
    flag = 0x50 if variant == 'plain' else 0x70
    code = '#![allow(dead_code)]\nuse std::{net::*,time::Duration};\n' + declaration
    code += f'\nconst _: () = assert!(std::mem::offset_of!(Config, enforce_http) == {flag});'
    if variant != 'plain':
        offset = 0x20 if variant == 'tail' else 0
        code += f'\nconst _: () = assert!(std::mem::offset_of!(Config, url_to_socket_addr) == {offset});'
    subprocess.run(['rustc', '+1.95.0', '--crate-type=lib', '--emit=metadata', '-o',
                    'work/hcfg-check.rmeta', '-'], input=code, text=True, check=True)


def main():
    print(SHA, hex(VA), hex(frame['end']), 'target', digest(target))
    assert frames[0x2e7c100]['end'] == 0x2e7d609
    assert read(0x2e7c141, 4, '.text') == bytes.fromhex('83792001')
    assert read(0x2e7c171, 4, '.text') == bytes.fromhex('488d5120')
    all_builds = {}
    for ver, prefix in [('0.14.16', 'hl_hf_probe'), ('0.14.29', 'hl_h2_probe')]:
        for variant in ('map', 'tail', 'plain'):
            check_layout(ver, variant)
        body, good = build('htailouta', prefix)
        assert (body, good) == build('htailoutb', prefix)
        other, early = build('houta', prefix)
        assert body == other
        assert (other, early) == build('houtb', prefix)
        plain, bad = build('hplainouta', prefix)
        assert good['relocation_qualified'] and bad['non_relocation_difference_offsets'] == [45]
        assert plain[45] == 0x50 and body[45] == 0x70
        assert [i for i in range(964) if body[i] != plain[i]] == [45]
        for wrong in [read(VA+1, 964), bytes([target[0]^1])+target[1:]]:
            assert not compare(body, wrong, good['relocations'])['relocation_qualified']
        for mode, row in [('tail', good), ('early', early), ('plain', bad)]:
            print(ver, mode, row['source_body_sha256'], 'raw', row['raw_equal_bytes'],
                  'fixed', row['non_relocation_bytes'], 'differences', row['non_relocation_difference_offsets'],
                  'trace line', row['tracing']['object_line'])
        checks = helper_checks('htailouta', prefix, good)
        assert checks == helper_checks('htailoutb', prefix, good)
        for h in checks:
            print(hex(h['start']), h.get('source_size'), h.get('target_size'), h.get('relocation_qualified'), h['symbol'][:22])
        good['helper_comparisons'] = checks
        all_builds[ver] = dict(tail=good, early=early, plain=bad)
    assert len({v['tail']['source_body_sha256'] for v in all_builds.values()}) == 1
    report = dict(target_sha256=SHA, target_body_sha256=digest(target), frame=frame,
                  target_cfi=cfi[17:].hex(), builds=all_builds)
    for filename, data in [('body.bin', body), ('records.json', (json.dumps(report, indent=1)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/filename).write_bytes(data)
        else:
            assert not sys.argv[1:] and (HERE/filename).read_bytes() == data


if __name__ == '__main__':
    main()
