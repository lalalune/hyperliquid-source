"""RE-011 #3917. Compare unlinked vote writers and their exact call paths."""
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
# Object symbol suffix, exact entry, independently registered dependency.
CALLS = {
    'to_hex_raw': (0x2eabb50, 'vendored-crates'),
    'write_str': (0x25e8750, 'vendored-crates'),
    'write_uint': (0x25e9c70, 'vendored-crates'),
    'write_map_len': (0x25e7670, 'vendored-crates'),
    'write_array_len': (0x25e7940, 'vendored-crates'),
}
# Caller FDE, instruction, opcode, destination. The last edge is a second caller.
VOTES = {
    'DepositVote': (0x29205f0, 0x2920722, [
        (0x291e600, 0x291e69e, 'call', 0x28a9370),
        (0x28a9370, 0x28a95b8, 'call', 0x221e1c0),
        (0x221e1c0, 0x221e542, 'call', 0x28a2830),
        (0x28a2830, 0x28a294f, 'call', 0x29205f0),
        (0x2220fe0, 0x22212e8, 'call', 0x29205f0),
    ]),
    'WithdrawalVote': (0x2922950, 0x2922a82, [
        (0x291e600, 0x291e8e5, 'call', 0x293e660),
        (0x293e660, 0x293e69c, 'jmp', 0x28a8ea0),
        (0x28a8ea0, 0x28a90b2, 'call', 0x223d050),
        (0x223d050, 0x223d3d2, 'call', 0x28a1040),
        (0x28a1040, 0x28a115f, 'call', 0x2922950),
        (0x21f9c30, 0x21f9f5c, 'call', 0x2922950),
    ]),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


KEYS = {'user': 0x459fa4, 'destination': 0x5fe6d3, 'usd': 0x5fe6de}


def extract(elf, section, vote):
    first = 'user' if vote == 'DepositVote' else 'destination'
    sequence = ['write_map_len', 'write_array_len', first, 'write_str', 'to_hex_raw',
                'write_str', 'usd', 'write_str', 'write_uint']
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
            entry, dep = CALLS[name]
            field.update(entry=hex(entry), dependency=dep)
            if name == 'to_hex_raw':
                require(sym.name.endswith('_5votes10to_hex_raw'), 'hex symbol')
                kind, dest = 9, GOT
            else:
                require('3rmp6encode' in sym.name and str(len(name))+name+'Q' in sym.name
                        and '14FallibleWriter' in sym.name, 'rmp symbol ' + name)
                kind, dest = 4, entry
        require(r['r_info_type'] == kind and r['r_addend'] == -4
                and body[i:i+4] == bytes(4), 'unexpected object operand')
        fields.append(dict(field, type=kind, destination=hex(dest)))
    return body, fields


def build():
    results = {}
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
           '--bin', 'stream', '--', '-C', 'save-temps']
    print(' '.join(cmd), flush=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        subprocess.run(cmd, check=True, cwd=HERE, env=dict(os.environ,
                       CARGO_TARGET_DIR=tmp, RUSTFLAGS='-C symbol-mangling-version=v0'))
        for obj in Path(tmp).glob('release/deps/stream-*.stream.*.rcgu.o'):
            with obj.open('rb') as stream:
                elf = ELFFile(stream)
                for section in elf.iter_sections():
                    if not (section.name.startswith('.text.') and '9serialize' in section.name
                            and '10SerializerQ' in section.name and '14FallibleWriter' in section.name):
                        continue
                    for vote in VOTES:
                        if vote not in section.name:
                            continue
                        require(vote not in results, 'duplicate serializer')
                        results[vote] = extract(elf, section, vote)
    require(results.keys() == VOTES.keys(), 'missing serializer')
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
    require(len(mask) == 36, 'mask overlap')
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
    require(rows == [(8, 0, CALLS['to_hex_raw'][0])], 'GOT RELATIVE binding')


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
    print('three altered target keys rejected')
    got = elf.get_section_by_name('.got')
    require(got['sh_addr'] <= GOT <= got['sh_addr'] + got.data_size - 8, 'GOT bounds')
    check_got([(r['r_info_type'], r['r_info_sym'], r['r_addend'])
               for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_offset'] == GOT])
    require(reject(check_got, [(8, 0, CALLS['write_str'][0])]), 'wrong helper')
    text = elf.get_section_by_name('.text')
    delta = text['sh_addr'] - text['sh_offset']
    fdes = {r['start']: r['end'] for r in fde_extents(image)[1] if r['section'] == '.text'}

    def code(addr):
        return image[addr-delta:fdes[addr]-delta]

    wins = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115']
    for label, (addr, dep) in CALLS.items():
        w, = [w for w in wins if w['start'] == addr]
        require(w['end'] == fdes[addr] and w.get('dependency') == dep and label in w['label']
                and sha(code(addr)) == w['target_body_sha256'], 'callee ' + label)
    for caller, site, addr, key in [(0x291e600, 0x291e67a, 0x5fe820, b'eth_id_to_deposit_votes'),
                                    (0x293e660, 0x293e671, 0x5fe856, b'withdrawal_signatures')]:
        offset = site - caller
        expected = b'\x48\x8d\x35' + struct.pack('<i', addr-site-7)
        require(code(caller)[offset:offset+7] == expected and image[addr:addr+len(key)] == key,
                'Bridge2 field ' + key.decode())
    compiler = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    require(compiler.startswith('rustc 1.95.0 '), 'toolchain')
    (ROOT / 'work').mkdir(exist_ok=True)
    results = build()
    require(results == build(), 'clean rebuild')
    print(compiler, 'two clean builds agree, swapped GOT helper rejected')
    records = {}
    files = {}
    for vote, (start, end, edges) in VOTES.items():
        body, fields = results[vote]
        target = code(start)
        require(fdes[start] == end, 'FDE')
        compare(start, target, body, fields)
        controls = reject(compare, start, target, bytes([body[0]^1])+body[1:], fields)
        for field in fields:
            changed = bytearray(target)
            i = field['offset']
            other = GOT+8 if field['type'] == 9 else (
                0x25e9c70 if field['symbol'] == 'write_str' else 0x25e8750)
            struct.pack_into('<i', changed, i, other-start-i-4)
            controls += reject(compare, start, changed, body, fields)
        # Change only a key displacement to the other vote's valid literal.
        key = fields[2]
        changed = bytearray(target)
        other_key = 'destination' if key['symbol'] == 'user' else 'user'
        i = key['offset']
        struct.pack_into('<i', changed, i, KEYS[other_key]-start-i-4)
        controls += reject(compare, start, changed, body, fields)
        for caller, site, op, dest in edges:
            require(dest in fdes, 'not a function entry')
            check_edge(code(caller), caller, site, op, dest)
            changed = bytearray(code(caller))
            changed[site-caller+1] ^= 1
            controls += reject(check_edge, changed, caller, site, op, dest)
        # Even with identical dependency lists, the serializers are not interchangeable.
        other, = [name for name in VOTES if name != vote]
        controls += reject(compare, start, target, *results[other])
        raw = [i for i, b in enumerate(body) if target[i] != b]
        records[vote] = dict(start=hex(start), end=hex(end), target_sha256=sha(target),
                             object_sha256=sha(body), raw_differences=raw,
                             non_relocation_differences=0, relocations=fields,
                             edges=[[hex(a), hex(b), op, hex(d)] for a,b,op,d in edges],
                             rejected=controls)
        filename = vote + '.o.bin'
        files[filename] = body
        path = str(HERE.relative_to(ROOT))
        evidence = path + '/records.json'
        row = dict(id=f'node115-i3917-bridge-stream-votes-{start:x}',
                   label=f'Bridge2 {vote} MessagePack serialize via FallibleWriter ({start:#x})',
                   component='bridge', target='node115', start=start, end=end,
                   target_body_sha256=sha(target),
                   source=dict(path=path+'/'+filename, encoding='binary', offset=0,
                               length=len(body), body_sha256=sha(body)),
                   source_kind='Independent Rust 1.95.0 Serde derive, unlinked post-ThinLTO object',
                   boundary_basis='Complete #115 FDE, Bridge2 field path and two callers, nine verified RELA bindings',
                   evidence=evidence, relocations=dict(path=evidence, pointer=['votes',vote,'relocations']))
        overlaps = [w for w in wins if w['start'] < end and start < w['end']]
        require(overlaps == [row] or (write and not overlaps), 'overlap or registry mismatch')
        print(vote, hex(start), len(body), 'bytes,', len(raw), 'raw differences, 0 outside RELA,',
              len(fields), 'bindings,', controls, 'controls rejected, prior windows:', len(overlaps))
        if write and not overlaps:
            files['stream-' + vote + '.row'] = json.dumps(row, sort_keys=True).encode()
    report = dict(sha256=DIGEST, rustc=compiler, votes=records)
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
