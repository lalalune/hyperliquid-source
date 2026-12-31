"""RE-011 #3917. Compare unlinked withdrawal key writers and their exact call paths."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry
from fde_extents import fde_extents

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
GOT = 0x64e4d08
# Each pair gives Vec and FallibleWriter entries in that order.
HELPERS = {
    'write_map_len': (0x25e7540, 0x25e7670),
    'write_array_len': (0x25e7c10, 0x25e7940),
    'write_str': (0x25e8bf0, 0x25e8750),
    'write_uint': (0x25e9f10, 0x25e9c70),
    'do_reserve_and_handle': (0x231e050, None),
    'to_hex_raw': (0x2eabb50, 0x2eabb50),
}
KEYS = {'u': 0x5fec77, 'n': 0x5fe81b}
EDGES = [
    (0x291e600, 0x291e8e5, 'call', 0x293e660),
    (0x293e660, 0x293e69c, 'jmp', 0x28a8ea0),
    (0x28a8ea0, 0x28a90b2, 'call', 0x223d050),
    (0x223d050, 0x223d313, 'call', 0x2296c30),
    (0x223d050, 0x223d474, 'call', 0x2299450),
    (0x2296c30, 0x2296d04, 'call', 0x2920cd0),
    (0x2299450, 0x2299532, 'jmp', 0x2920e00),
]
ROWS = [
    ('FallibleWriter', 0x2920cd0, 0x2920dff, ['write_map_len', 'write_array_len',
     'u', 'write_str', 'to_hex_raw', 'write_str', 'n', 'write_str', 'write_uint']),
    ('Vec', 0x2920e00, 0x292100a, ['to_hex_raw', 'write_str', 'write_uint']
     + ['do_reserve_and_handle']*5),
]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(elf, section, writer, sequence):
    index = int(writer == 'FallibleWriter')
    fields = []
    body = section.data()
    symtab = elf.get_section_by_name('.symtab')
    relas = elf.get_section_by_name('.rela' + section.name).iter_relocations()
    for r, name in zip(relas, sequence, strict=True):
        sym = symtab.get_symbol(r['r_info_sym'])
        i = r['r_offset']
        field = dict(offset=i, width=4, symbol=name, addend=-4)
        if name in KEYS:
            kind = 2
            dest = KEYS[name]
            literal = elf.get_section(sym['st_shndx'])
            require(literal.name.startswith('.rodata') and sym['st_value'] == 0
                    and literal.data() == name.encode(), 'object key ' + name)
        else:
            entry = HELPERS[name][index]
            dep = 'rust-alloc' if name == 'do_reserve_and_handle' else 'vendored-crates'
            field.update(entry=hex(entry), dependency=dep)
            if name == 'to_hex_raw':
                require(sym.name.endswith('_5votes10to_hex_raw'), 'hex symbol')
                kind, dest = 9, GOT
            else:
                if name == 'do_reserve_and_handle':
                    require('7raw_vec' in sym.name and '21do_reserve_and_handle' in sym.name,
                            'reserve symbol')
                else:
                    mode = '14FallibleWriter' if index else '3vec3Vech'
                    require('3rmp6encode' in sym.name and str(len(name))+name in sym.name
                            and mode in sym.name, 'helper symbol ' + name)
                kind, dest = 4, entry
        require(r['r_info_type'] == kind and r['r_addend'] == -4
                and body[i:i+4] == bytes(4), 'unexpected object operand')
        fields.append(dict(field, type=kind, destination=hex(dest)))
    return body, fields


def build(control=False):
    results = {}
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
           '--bin', 'stream', '--', '-C', 'save-temps']
    print(' '.join(cmd), flush=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        subprocess.run(cmd, check=True, cwd=HERE, env=dict(os.environ,
                       CARGO_TARGET_DIR=tmp, RUSTFLAGS='-C symbol-mangling-version=v0'
                       + (' --cfg plain_nonce' if control else '')))
        for obj in Path(tmp).glob('release/deps/stream-*.stream.*.rcgu.o'):
            with obj.open('rb') as stream:
                elf = ELFFile(stream)
                for section in elf.iter_sections():
                    if not (section.name.startswith('.text.') and '9serializeQ' in section.name
                            and '9rmp_serde6encode10Serializer' in section.name):
                        continue
                    for writer, start, _, sequence in ROWS:
                        mode = '14FallibleWriter' if writer == 'FallibleWriter' else '3vec3Vech'
                        if '12UserAndNonce' in section.name and mode in section.name:
                            require(start not in results, 'duplicate serializer')
                            results[start] = (len(section.data()) if control else
                                              extract(elf, section, writer, sequence))
    require(len(results) == len(ROWS), 'missing serializer')
    return results


def compare(start, target, body, fields):
    require(len(target) == len(body), 'extent')
    insns = {a: (n, op) for a, n, op, _ in MD.disasm_lite(target, start)}
    require(sum(n for n, _ in insns.values()) == len(body), 'incomplete decode')
    mask = set()
    for field in fields:
        i = field['offset']
        size, op = {2: (7, 'lea'), 4: (5, 'call'), 9: (6, 'call')}[field['type']]
        site = start + i + 4 - size
        require(insns.get(site) == (size, op), 'operand boundary')
        dest = start + i + 4 + struct.unpack_from('<i', target, i)[0]
        require(hex(dest) == field['destination'], 'wrong call at ' + hex(site))
        mask.update(range(i, i + 4))
    require(len(mask) == len(fields)*4, 'mask overlap')
    require(all(b == body[i] for i, b in enumerate(target) if i not in mask), 'ordinary byte')


def check_edge(code, start, site, opcode, dest):
    decoded = {a: (n, op, args) for a, n, op, args in MD.disasm_lite(code, start)}
    require(decoded.get(site) == (5, opcode, hex(dest)), 'edge at ' + hex(site))


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return 1
    raise RuntimeError('corruption accepted')


def check_got(rows):
    require(rows == [(8, 0, HELPERS['to_hex_raw'][0])], 'GOT RELATIVE binding')


def check_keys(rodata, base):
    for key, addr in KEYS.items():
        i = addr - base
        require(0 <= i <= len(rodata)-len(key) and rodata[i:i+len(key)] == key.encode(),
                'target key ' + key)


def main(write):
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(image) == DIGEST, 'node digest')
    print(HERE.name, DIGEST, flush=True)
    elf = ELFFile(io.BytesIO(image))
    ro = elf.get_section_by_name('.rodata')
    data = bytearray(ro.data())
    check_keys(data, ro['sh_addr'])
    for addr in KEYS.values():
        i = addr - ro['sh_addr']
        data[i] ^= 1
        reject(check_keys, data, ro['sh_addr'])
        data[i] ^= 1
    print('two altered target keys rejected')
    got = elf.get_section_by_name('.got')
    require(got['sh_addr'] <= GOT <= got['sh_addr'] + got.data_size - 8, 'GOT bounds')
    check_got([(r['r_info_type'], r['r_info_sym'], r['r_addend'])
               for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_offset'] == GOT])
    require(reject(check_got, [(8, 0, HELPERS['write_str'][0])]), 'wrong helper')
    text = elf.get_section_by_name('.text')
    delta = text['sh_addr'] - text['sh_offset']
    fdes = {r['start']: r['end'] for r in fde_extents(image)[1] if r['section'] == '.text'}

    def code(addr):
        return image[addr-delta:fdes[addr]-delta]

    wins = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115']
    for label, entries in HELPERS.items():
        dep = 'rust-alloc' if label == 'do_reserve_and_handle' else 'vendored-crates'
        for addr in set(entries) - {None}:
            w, = [w for w in wins if w['start'] == addr]
            require(w['end'] == fdes[addr] and w.get('dependency') == dep and
                    label in w['label'] and
                    sha(code(addr)) == w['target_body_sha256'], 'callee ' + label)
    for caller, site, op, dest in EDGES:
        require(dest in fdes, 'FDE entry')
        check_edge(code(caller), caller, site, op, dest)
        reject(check_edge, code(caller), caller, site, op, dest+1)
    print(len(EDGES), 'calls and jumps verified and shifted targets rejected')
    field = 0x5fe856
    expected = b'\x48\x8d\x35' + struct.pack('<i', field-0x293e678)
    require(code(0x293e660)[17:24] == expected and
            image[field:field+21] == b'withdrawal_signatures', 'Bridge2 field')
    compiler = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    require(compiler.startswith('rustc 1.95.0 '), 'toolchain')
    (ROOT / 'work').mkdir(exist_ok=True)
    results = build()
    require(results == build(), 'clean rebuild')
    print(compiler, 'two clean builds agree, swapped GOT helper rejected')
    plain = build(control=True)
    require(plain == {0x2920cd0:306, 0x2920e00:534}, 'plain u64 control')
    print('plain u64 lengths', plain[0x2920cd0], plain[0x2920e00])
    records = {}
    files = {}
    for writer, start, end, _ in ROWS:
        body, fields = results[start]
        target = code(start)
        require(fdes[start] == end, 'FDE')
        compare(start, target, body, fields)
        controls = reject(compare, start, target, bytes([body[0]^1])+body[1:], fields)
        for field in fields:
            changed = bytearray(target)
            i = field['offset']
            name = field['symbol']
            if name in KEYS:
                other = KEYS['u' if name != 'u' else 'n']
            elif name == 'to_hex_raw':
                other = GOT + 8
            elif name == 'do_reserve_and_handle':
                other = 0x25e8bf0
            else:
                other = HELPERS[name][int(writer == 'Vec')]
            struct.pack_into('<i', changed, i, other-start-i-4)
            controls += reject(compare, start, changed, body, fields)
        raw = [i for i, b in enumerate(body) if target[i] != b]
        records[writer] = dict(start=start, end=end, source_offset=0, target_sha256=sha(target),
                             source_body_sha256=sha(body), raw_differences=raw,
                             non_relocation_differences=0, relocations=fields,
                             plain_u64_length=plain[start],
                             rejected=controls)
        filename = writer + '.o.bin'
        files[filename] = body
        path = str(HERE.relative_to(ROOT))
        evidence = path + '/records.json'
        row = dict(id=f'node115-i3917-bridge-withdrawal-key-{start:x}',
                   label=f'Bridge2 UserAndNonce MessagePack serialize via {writer} ({start:#x})',
                   component='bridge', target='node115', start=start, end=end,
                   target_body_sha256=sha(target),
                   source=dict(path=path+'/'+filename, encoding='binary', offset=0,
                               length=len(body), body_sha256=sha(body)),
                   source_kind='Independent Rust 1.95.0 Serde derive, unlinked release object',
                   boundary_basis='Complete #115 FDE, Bridge2 withdrawal tuple path, literals and exact helper bindings',
                   evidence=evidence, relocations=dict(path=evidence, pointer=['records',writer,'relocations']))
        overlaps = [w for w in wins if w['start'] < end and start < w['end']]
        require(overlaps == [row] or (write and not overlaps), 'overlap or registry mismatch')
        print(writer, hex(start), len(body), 'bytes,', len(raw), 'raw differences, 0 outside RELA,',
              len(fields), 'bindings,', controls, 'controls rejected, prior windows:', len(overlaps))
        if write and not overlaps:
            files['nonce-' + writer + '.row'] = json.dumps(row, sort_keys=True).encode()
    report = dict(sha256=DIGEST, rustc=compiler, records=records,
                  edges=[[hex(a),hex(b),op,hex(d)] for a,b,op,d in EDGES])
    files['records.json'] = (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()
    for name, data in files.items():
        if name.endswith('.row'):
            (ROOT / 'work' / name).write_bytes(data)
        elif write:
            (HERE / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    main(parser.parse_args().write)
