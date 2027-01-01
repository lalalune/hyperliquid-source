"""RE-007 #3916. Four #115 rmp-serde sequence reads from two Clearinghouse decoders."""
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
pair = runpy.run_path('research/work-items/RE-007-risk-margin-pair/verify.py')
tier, require, decode, sha, compare, NODE = (pair[k] for k in
    ('tier', 'require', 'decode', 'sha', 'compare', 'NODE'))
# start -> size, parent, site, direct decoder start, decoder end, map path site
READS = {
    0x18bbbc0: (128, 0x1beb080, 0x1bef432, 0x1932410, 0x1932d5a, 0x1bebbe5),
    0x30443e0: (128, 0x3274e70, 0x32793e1, 0x30546c0, 0x305500a, 0x3275540),
    0x18b87f0: (157, 0x1beb080, 0x1bef830, 0x17b9270, 0x17b9505, 0x1bec12a),
    0x30413e0: (157, 0x3274e70, 0x32797e2, 0x2f3ccf0, 0x2f3cf9e, 0x3275aa7),
}
STRINGS = {
    0x1c31270: (0x1c34292, 0x1c31517, 0x641f2c0),
    0x1a568d0: (0x1a5901f, 0x1a56dca, 0x641f2d0),
    0x33900c0: (0x339306d, 0x3390371, 0x64648b0),
    0x30fef80: (0x31016f7, 0x30ff483, 0x64648a0),
    0x1beb080: (0x1bf03eb, 0x1becc08, 0x641f0e0),
    0x3274e70: (0x327a352, 0x3276a92, 0x64646c0),
    0x1932410: (0x1932d5a, 0x19329f9, 0x641ece0),
    0x30546c0: (0x305500a, 0x3054ca9, 0x64642f0),
}
# Visitor -> enum decoder, call site, variant expectation.
VARIANTS = {
    0x1c31270: (0x17b9270, 0x17b937b, b'Hip3 with 6 elements'),
    0x1a568d0: (0x17b9270, 0x17b93bf, b'Main with 4 elements'),
    0x33900c0: (0x2f3ccf0, 0x2f3cf22, b'Hip3 with 6 elements'),
    0x30fef80: (0x2f3ccf0, 0x2f3cf77, b'Main with 4 elements'),
}
ROLES = {128: ('4Rate', '9any_inner', '17UsdcNtlScaleSerde'),
         157: ('7Payload', '16deserialize_enum', '7Payload')}


def frames(text, addr, size):
    key = f' pc={addr:016x}..{addr+size:016x}'
    require(text.count(key) == 1, 'ambiguous FDE')
    lines = text.split(key)[1].strip().split('\n\n')[0].splitlines()
    return [lines[0].split(), *[[int(pc, 16)-addr, *row] for pc, *row in map(str.split, lines[1:])]]


def object_frames(elf, obj, sym, size):
    # Two 157-byte FDEs share PC=0. Select by the initial_location relocation.
    rel = elf.get_section_by_name('.rela.eh_frame')
    syms = elf.get_section(rel['sh_link'])
    r, = (r for r in rel.iter_relocations()
          if syms.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx'])
    dst = syms.get_symbol(r['r_info_sym'])
    require((r['r_info_type'], r['r_addend'], dst['st_value']) == (2, 0, 0), 'FDE link')
    text = subprocess.check_output(['readelf', '-wF', obj], text=True)
    prefix = f"{r['r_offset']-8:08x} "
    block, = (b for b in text.split('\n\n') if b.strip().startswith(prefix))
    return frames(block, 0, size)


def build(outline):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp).resolve()
        pair['prepare'](out, 0)
        (out/'src/main.rs').write_bytes((HERE/'seed.rs').read_bytes())
        if outline:
            enc = out/'rmp-serde/src/decode.rs'
            s = enc.read_text()
            pos = s.index('#[inline]\n    fn next_element_seed', s.index('struct SeqAccess<'))
            enc.write_text(s[:pos] + s[pos:].replace('#[inline]', '#[inline(never)]', 1))
        env = dict(os.environ, CARGO_HOME=str(out/'home'), CARGO_TARGET_DIR=str(out/'target'),
                   CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='2', RUSTFLAGS=tier['FLAGS'])
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        p = subprocess.run(tier['CMD'], cwd=out, env=env, text=True, capture_output=True)
        require(p.returncode == 0, p.stderr)
        defs, found = {}, {}
        for obj in (out/'target/release/deps').glob('risk_margin_table_serde-*.rcgu.o'):
            data = obj.read_bytes()
            if not data.startswith(b'\x7fELF'):
                continue
            elf = ELFFile(io.BytesIO(data))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                    continue
                defs[sym.name] = sym['st_size']
                if not all(x in sym.name for x in ('9rmp_serde6decode', '9SeqAccessINt',
                           '13ReadRefReaderSh', '17next_element_seed', '11PhantomData')):
                    continue
                for size, (hint, *_) in ROLES.items():
                    if hint not in sym.name:
                        continue
                    require(size not in found, 'duplicate specialization')
                    name, body, fields = tier['extract'](elf, sym)
                    rels = [dict(offset=i, width=4, kind=k, addend=a, symbol=n)
                            for i, k, a, n, _ in fields]
                    rules = object_frames(elf, obj, sym, size)
                    found[size] = (name, body, rels, rules)
        if not outline:
            require(not found, 'changed default build')
            print('Default build: neither standalone specialization emitted')
            return
        require(found.keys() == ROLES.keys(), 'specializations')
        return {s: (*v, defs[v[2][0]['symbol']]) for s, v in found.items()}


# Conditional jump after this reader, invalid_length block and helper.
MISSING = {
    0x18bbbc0: (0x1bef44f, 0x1befd27, 0x17fbb40),
    0x30443e0: (0x32793fe, 0x3279cdc, 0x2f7fe90),
    0x18b87f0: (0x1bef8ee, 0x1befd4c, 0x17fbb40),
    0x30413e0: (0x32798a0, 0x3279d01, 0x2f7fe90),
}


def ordinal(va, ins, fields):
    size, parent, site, *_ = READS[va]
    jmp, block, helper = MISSING[va]
    index, field, branch = (14, 'usdc_ntl_scale', 'jne') if size == 128 else (17, 'moh', 'je')
    require(site < jmp and ins[jmp].mnemonic == branch and
            ins[jmp].operands[0].imm == block, 'missing branch')
    start = ins[block]
    require(start.bytes[:3] == b'\x48\x8d\x15' and
            block+7+start.disp == STRINGS[parent][2], 'parent expectation')
    arg, call = ins[block+22], ins[block+27]
    require(arg.bytes == b'\xbe' + struct.pack('<I', index) and call.mnemonic == 'call'
            and call.operands[0].imm == helper, 'missing index')
    require(fields[index]['name'] == field, 'matcher')
    print('missing', hex(jmp), ins[jmp].bytes.hex(), hex(block), arg.bytes.hex(),
          hex(helper), fields[index])


def target():
    data = NODE.read_bytes()
    require(sha(data) == tier['SHA'], 'digest')
    e = ELFFile(io.BytesIO(data))
    fdes = {r['start']: r for r in tier['eh_frame_records'](data)[1]}
    rel = e.get_section_by_name('.rela.dyn')
    slots = {r['r_offset']: r for r in rel.iter_relocations()}
    mem = slots[0x64df508]
    require(mem['r_info_type'] == 6 and
            e.get_section(rel['sh_link']).get_symbol(mem['r_info_sym']).name == 'memcpy', 'import')

    def read(va, n):
        off, = e.address_offsets(va, n)
        return data[off:off+n]

    from clearinghouse_fields_115 import bind
    fields = bind(data)['clearinghouse']['fields']
    parents = {}
    for va, (end, site, slot) in STRINGS.items():
        require(fdes[va]['end'] == end, 'string owner')
        ins = {i.address: i for i in decode(read(va, end-va), va)}
        parents[va] = ins
        op = ins[site]
        require(op.bytes[:3] == b'\x48\x8d\x15' and site+7+op.disp == slot, 'string xref')
        r = slots[slot]
        require((r['r_info_type'], r['r_info_sym']) == (8, 0), 'string relocation')
        addr = r['r_addend']
        length = struct.unpack('<Q', read(slot+8, 8))[0]
        literal = read(addr, length)
        if va in VARIANTS:
            owner, call, suffix = VARIANTS[va]
            expected = b'struct variant MainOrHip3::' + suffix
            ops = decode(read(owner, fdes[owner]['end']-owner), owner)
            edge, = (i for i in ops if i.address == call)
            require(edge.mnemonic == 'call' and edge.operands[0].type == capstone.CS_OP_IMM
                    and edge.operands[0].imm == va, 'variant edge')
            print('variant', hex(owner), hex(call), edge.bytes.hex(), hex(va))
        elif va in (0x1beb080, 0x3274e70):
            expected = b'struct Clearinghouse with 19 elements'
        else:
            expected = b'tuple struct UsdcNtlScaleSerde with 2 elements'
        require(literal == expected, 'expectation')
        print(hex(site), op.bytes.hex(), hex(slot), hex(addr), literal)
    bodies = {}
    text = e.get_section_by_name('.text')
    for va, (size, owner, site, callee, end, direct) in READS.items():
        require(text['sh_addr'] <= va and va+size <= text['sh_addr']+text['sh_size'], 'text')
        require(fdes[va]['end'] == va+size and fdes[va]['lsda'] is None and
                fdes[callee]['end'] == end, 'FDE')
        for dest, expected in ((va, site), (callee, direct)):
            sites = [i.address for i in parents[owner].values() if i.mnemonic == 'call'
                     and i.operands[0].type == capstone.CS_OP_IMM and i.operands[0].imm == dest]
            require(sites == [expected], 'parent edge')
            print(hex(owner), hex(expected), parents[owner][expected].bytes.hex(), hex(dest))
        ordinal(va, parents[owner], fields)
        bodies[va] = read(va, size)
        print(fdes[va], 'file', hex(next(e.address_offsets(va, size))), bodies[va].hex())
    return bodies


def inspect(va, node, body, rels):
    size, _, _, callee, _, _ = READS[va]
    require(len(node) == len(body) == size, 'extent')
    fields = [(29 if size == 128 else 46, 4, callee)]
    if size == 157:
        fields.append((120, 9, 0x64df508))
    require(len(rels) == len(fields), 'field count')
    for (pos, kind, dst), r in zip(fields, rels):
        require((r['offset'], r['width'], r['kind'], r['addend']) ==
                (pos, 4, kind, -4), 'RELA')
        if kind == 4:
            require(all(k in r['symbol'] for k in ROLES[size][1:]), 'decoder')
            opcode = b'\xe8'
        else:
            require(r['symbol'] == 'memcpy', 'import')
            opcode = b'\xff\x15'
        require(body[pos-len(opcode):pos+4] == opcode + bytes(4), 'object operand')
        require(va+pos+4+struct.unpack_from('<i', node, pos)[0] == dst, 'destination')
    result = compare(body, node, rels)
    require(result['relocation_qualified'], 'unmasked')
    calls = [i.address+i.size-4 for i in decode(node, 0) if i.mnemonic == 'call']
    require(calls == [p for p, _, _ in fields], 'call boundaries')
    return result


def save(name, data):
    path = HERE / name
    if '--write' in sys.argv:
        path.write_bytes(data)
    require(path.read_bytes() == data, name)
    print(name, sha(data))


def main():
    print('RE-007 #3916 risk node #115', tier['SHA'], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print(subprocess.check_output(['readelf', '--version'], text=True).splitlines()[0])
    print(tier['FLAGS'], *tier['CMD'])
    nodes = target()
    if '--baseline' in sys.argv:
        build(False)
    built = build(True)
    require(built == build(True), 'repeat build')
    print('Two clean builds agree on both functions, RELAs, decoder sizes and CFI')
    text = subprocess.check_output(['readelf', '-wF', NODE], text=True)
    reject, flip = tier['reject'], tier['flip']
    for size, (name, body, rels, rules, helper) in built.items():
        print(name, body.hex())
        save(f'read-{size}.bin', body)
    records = {}
    for va, node in nodes.items():
        size, parent, site, dest, end, direct = READS[va]
        name, body, rels, rules, helper = built[size]
        require(frames(text, va, size) == rules, 'CFI')
        result = inspect(va, node, body, rels)
        print(hex(va), result, 'CFI rows', len(rules)-1, 'decoder bytes target/object', end-dest, helper)
        for r in rels:
            reject('destination', inspect, va, flip(node, r['offset']), body, rels)
        reject('extent', inspect, va, node[:-1], body, rels)
        reject('field count', inspect, va, node, body, rels[1:])
        reject('RELA', inspect, va, node, body, [dict(rels[0], addend=0), *rels[1:]])
        reject('decoder', inspect, va, node, body, [dict(rels[0], symbol='other'), *rels[1:]])
        for pos in ([14, 38, 127] if size == 128 else [31, 114, 156]):
            reject('unmasked', inspect, va, flip(node, pos), body, rels)
        print('Rejected all retargeted calls, truncation, missing field, wrong addend, wrong decoder and three byte changes')
        records[hex(va)] = dict(target_sha256=tier['SHA'], start=va, end=va+size,
            parent=parent, caller_site=site, parallel_site=direct, decoder=dest,
            decoder_size=end-dest, object_decoder_size=helper,
            memcpy_slot=0x64df508 if size == 157 else None,
            target_body_sha256=sha(node), source_body_sha256=sha(body), symbol=name,
            relocations=rels, comparison=result, cfi=rules)
    save('records.json', (json.dumps(records, indent=2, sort_keys=True)+'\n').encode())


if __name__ == '__main__':
    main()
