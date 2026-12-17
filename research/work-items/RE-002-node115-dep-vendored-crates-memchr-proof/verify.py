"""Offline RE-002 detector replay. Run from repository root."""
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parent.parent
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CRATES = {
    '2.7.4': '78ca9ab1a0babb1e7d5695e3530886289c18cf2f87ec19a575a0abdce112e3a3',
    '2.8.3': 'cf8baf1c55e62ffcace7a9f06f4bd9cd3f0c4beb022d3b367256b91b87513d98',
    '2.8.4': '4566d79b1fa17cb1520b5ec00f8d8865b2121b8e2e27a6ebbac504f45d86eb36',
}
ROLES = ('memrchr_raw', 'count_raw')


def checked(path, digest):
    data = path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest, path
    return data


def inventory(data):
    vendor = json.loads((ROOT/'RE-002-node115-vendor-inventory/inventory.json').read_bytes())
    facts = json.loads((ROOT/'RE-002-build-provenance/provenance-115.json').read_bytes())
    row, = [r for r in vendor['vendored'] if r['directory'] == 'memchr']
    fact, = [r for r in facts['facts'] if r['value'] == dict(dir='memchr', version_in_path=None)]
    assert row['version_in_path'] is None and vendor['target']['sha256'] == NODE
    prefix = b'z_vendor/memchr/'
    assert data.count(prefix) == fact['evidence']['occurrences'] == len(row['source_files']) == 2
    assert data.find(prefix) == int(fact['evidence']['file_offset'], 16)
    for file in row['source_files']:
        path = vendor['build_root'].encode() + b'/' + prefix + file.encode()
        assert data.count(path) == 1
        print(file, hex(data.index(path)))


def records(name, digest, body):
    packet = ROOT / ('RE-002-node115-' + name + '-link')
    report = json.loads(checked(packet/'linked-comparison.json', digest))
    assert report['target_sha256'] == NODE
    linked = (packet/'linked-code.bin').read_bytes()
    for r in report['records']:
        va = int(r['id'].split('-')[-1], 16)
        start = r['offset']
        code = linked[start:start+r['length']]
        assert len(code) == r['length'] and code == body(va, len(code))
        yield va, r, code


def rip(code, va, off):
    return va + off + 4 + struct.unpack_from('<i', code, off)[0]


def anchors(elf, body):
    rel = {addr: add for addr, info, add in struct.iter_unpack(
        '<QQq', elf.get_section_by_name('.rela.dyn').data()) if info == 8}
    mem = list(records('memchr', '57122d197fcfddc33ded0c1d46eca62928acb0ea5dcfbb007932b581b0d235eb', body))
    readers = list(records('json-read-positions', 'db0ca7e8005bb2e5c8dbecb59fb55e40a39cf0c288cb986bd4b5a5c707276793', body))
    cpu = {}
    for va, r, code in mem:
        if 'memchr2_raw6detect' in r['symbol']:
            for f in r['fields']:
                if 'std_detect' in f['name']:
                    slot = rip(code, va, f['offset'])
                    assert slot == f['destination']
                    cpu[f['name']] = slot
                    print('shared', f['name'], hex(slot), '->', hex(rel[slot]))
    assert len(cpu) == 2
    va, caller, code = next(t for t in readers if 'position_of_index' in t[1]['source_symbol'])
    result = {}
    for role in ROLES:
        off, = [o for o, k, a, name in caller['fields'] if role+'2FN' in name and (k, a) == (9, -4)]
        slot = rip(code, va, off)
        assert code[off-3:off] == bytes.fromhex('488b05')
        assert code[off+4:off+17] == bytes.fromhex('488b00bf0a0000004c89feffd0')
        # Check the return ABI at the actual call sites before using the GOT.
        if role == 'memrchr_raw':
            # cmp rax,1 / jne / sub rdx,r15 / lea r12,[rdx+1]
            assert code[off+17:off+30] == bytes.fromhex('4883f80175214c29fa4c8d6201')
        else:
            # inc rax / je overflow / sub rbx,r12 / jb underflow
            assert code[off+17:off+27] == bytes.fromhex('48ffc074294c29e37231')
        cell = rel[slot]
        detector = rel[cell]
        dest = dict(cpu)
        dest['FN'] = slot
        for backend in ('find_sse2', 'find_avx2'):
            dest[backend], = [v for v, r, _ in mem if role+'9'+backend in r['symbol']]
        result[role] = detector, dest
        print(role, 'LF call', hex(va+off+15), 'GOT/cell/FDE', hex(slot), hex(cell), hex(detector),
              'SSE2/AVX2', hex(dest['find_sse2']), hex(dest['find_avx2']))
    return result


def check_fde(elf, va, code, index):
    frame = elf.get_section_by_name('.eh_frame')
    row = index[va]
    at = int(row['fde_va'], 16)
    offset = at - frame['sh_addr']
    data = frame.data()
    size, back, delta, length = struct.unpack_from('<IIiI', data, offset)
    cie = offset + 4 - back
    assert size >= 12 and offset+4+size <= len(data) and cie >= 0
    assert data[cie+4:cie+17] == bytes.fromhex('00000000017a5200017810011b')
    assert at + 8 + delta == va and length == len(code) == int(row['size'])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(code, va)}
    todo, seen = [va], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(capstone.CS_GRP_JUMP):
            if i.operands[0].type == capstone.CS_OP_IMM:
                todo.append(i.operands[0].imm)
            else:
                assert i.mnemonic == 'jmp' and i.op_str == 'rax' and pc+i.size == va+length
            if i.mnemonic == 'jmp':
                continue
        todo.append(pc+i.size)
    assert seen == set(ins) and sum(i.size for i in ins.values()) == length
    print('FDE', hex(at), hex(va), length, 'reachable instructions', len(seen))


def build(version, folder):
    name = 'memchr-' + version
    paths = ([Path(sys.argv[1])/(name+'.crate')] if len(sys.argv) > 1 else
             sorted(Path.home().glob('.cargo/registry/cache/*/'+name+'.crate')))
    with tarfile.open(fileobj=io.BytesIO(checked(paths[0], CRATES[version]))) as archive:
        archive.extractall(folder, filter='data')
    obj = folder/'memchr.o'
    subprocess.run(['rustc', '+1.95.0', '--crate-name', 'memchr', '--crate-type', 'rlib',
                    '--edition=2021', '--target', 'x86_64-unknown-linux-gnu', '--emit=obj',
                    '-Copt-level=3', '-Coverflow-checks=yes', '--cfg', 'feature="std"',
                    '--cfg', 'feature="alloc"', '--cfg', 'feature="default"',
                    '-o', obj, folder/name/'src/lib.rs'], check=True)
    return ELFFile(io.BytesIO(obj.read_bytes()))


def fields(obj, section):
    rel = obj.get_section_by_name('.rela'+section.name)
    symbols = obj.get_section(rel['sh_link'])
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        name = sym.name or obj.get_section(sym['st_shndx']).name
        assert sym['st_value'] == 0
        yield r['r_offset'], r['r_info_type'], r['r_addend'], name


def source(obj, role):
    section, = [s for s in obj.iter_sections() if s.name.startswith('.text.') and role+'6detect' in s.name]
    layout = []
    for off, kind, add, name in fields(obj, section):
        if role+'2FN' in name:
            cell = obj.get_section_by_name('.data.'+name)
            assert cell.data() == bytes(8)
            assert list(fields(obj, cell)) == [(0, 1, 0, section.name[6:])]
            name = 'FN'
        elif kind == 2:
            assert role+'9find_' in name
            name = next(k for k in ('find_sse2', 'find_avx2') if k in name)
        else:
            assert 'std_detect' in name
        assert add == -4
        layout.append((off, kind, add, name))
    assert [(o, k) for o, k, _, _ in layout] == [(7,9), (27,2), (43,9), (63,2), (70,9)]
    return section.data(), layout


def place(raw, layout, va, dest):
    out = bytearray(raw)
    for off, _, add, key in layout:
        assert out[off:off+4] == bytes(4)
        struct.pack_into('<i', out, off, dest[key]+add-(va+off))
    return bytes(out)


def main():
    node = checked(Path('artifacts/node/115/hl-node'), NODE)
    print('node115', NODE)
    inventory(node)
    elf = ELFFile(io.BytesIO(node))
    text = elf.get_section_by_name('.text')
    def body(va, length):
        offset = va - text['sh_addr']
        assert 0 <= offset <= text['sh_size']-length
        start = offset + text['sh_offset']
        return node[start:start+length]
    bindings = anchors(elf, body)
    with open('work/index/node-115-fde.tsv') as f:
        index = {int(r['start_va'], 16): r for r in csv.DictReader(f, delimiter='\t')}
    for va, _ in bindings.values():
        check_fde(elf, va, body(va, 87), index)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for version in CRATES:
        with tempfile.TemporaryDirectory(dir='work') as tmp:
            obj = build(version, Path(tmp))
        for role, (va, dest) in bindings.items():
            raw, layout = source(obj, role)
            target = body(va, 87)
            linked = place(raw, layout, va, dest)
            assert linked == target
            other = bindings[next(k for k in ROLES if k != role)][1]
            wrong = place(raw, layout, va, dict(dest, find_sse2=other['find_sse2'], find_avx2=other['find_avx2']))
            assert wrong != target
            corrupt = bytearray(raw)
            corrupt[raw.index(b'\x66\x85\xc0\x78')+3] ^= 1  # js -> jns
            assert place(corrupt, layout, va, dest) != target
            print(version, role, 'raw', sum(x == y for x,y in zip(raw,target)), 'linked', len(linked),
                  'swapped backend differences', sum(x != y for x,y in zip(wrong,target)),
                  'js->jns rejected', hashlib.sha256(linked).hexdigest())
            if version == '2.8.3':
                for off, kind, add, key in layout:
                    print('field', off, kind, add, key, hex(dest[key]))
                print('source', raw.hex())
                print('linked', linked.hex())


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('requires assertions')
    main()
