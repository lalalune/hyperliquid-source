"""RE-009 #3923. Static ELF comparison for the ABCI root leaf visitor family."""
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

import capstone as cs
from capstone import x86
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET = ROOT / 'artifacts/node/115/hl-node'
# Full FDE lengths. Multiple VAs must resolve every single operand identically.
FAMILY = {
    171: ('fixed', 1, [0x1419620, 0x1419d40, 0x141b650, 0x141b700]),
    166: ('fixed', 4, [0x1419c90, 0x141b470, 0x141bd00]),
    169: ('fixed', 8, [0x14199b0, 0x141b3c0]),
    180: ('fixed', 16, [0x141ba80]),
    194: ('fixed', 20, [0x141b9b0]),
    198: ('fixed', 32, [0x141b530, 0x141b7c0, 0x141bb50, 0x141bc20]),
    172: ('float', 8, [0x1419900]),
    311: ('write_bytes', None, [0x141a8c0]),
    35: ('name', None, [0x141b610, 0x141bed0]),
}
COLD = 0x141adb0
# Target slots, resolved target VAs/imports and required compiled symbol fragments.
GOT = {
    0x64df4a8: (COLD, '14write_all_cold'),
    0x64df4b0: (0x5ca84b0, '5ErrorNtNtCsgEmfK2I1SDS_4core3fmt7Display3fmt'),
    0x64df4b8: (0x5c9b900, '5stdio7__eprint'),
    0x64df4c0: (0x1680cab, '16panic_in_cleanup'),
    0x64df508: ('memcpy', 'memcpy'),
    0x64df510: (0x160b3a0, 'Blake3Hasher6update'),
    0x64df568: ('memmove', 'memmove'),
    0x64df570: (0x16817e0, '16slice_index_fail'),
    0x64df578: (0x5caa040, '8BufGuard'),
}
DIRECT = {0x141ab00: 'drop_in_place$LT$std..io..error..Error',
          0x141a8c0: '12root_writers11write_bytes'}
FORMAT = b'\x0chash error: \xc0\x01\n\0'
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


class Image:
    def __init__(self, data, target=False):
        self.data = data
        elf = ELFFile(io.BytesIO(data))
        self.segments = [(s['p_vaddr'], s['p_vaddr'] + s['p_filesz'], s['p_offset'])
                         for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        self.fdes = {(f['start'], f['end']): f['fde'] for f in eh_frame_records(data)[1]}
        self.dynamic = {}
        dynsyms = elf.get_section_by_name('.dynsym')
        for section in ['.rela.dyn', '.rela.plt']:
            for rel in elf.get_section_by_name(section).iter_relocations():
                k = rel['r_info_type']
                dest = rel['r_addend'] if k == 8 else dynsyms.get_symbol(rel['r_info_sym']).name
                self.dynamic[rel['r_offset']] = k, dest
        if target:
            return
        syms = elf.get_section_by_name('.symtab')
        self.functions = {s['st_value']: (s.name, s['st_size'])
                          for s in syms.iter_symbols() if s['st_info']['type'] == 'STT_FUNC'}
        self.static = {}
        for rel in elf.get_section_by_name('.rela.text').iter_relocations():
            sym = syms.get_symbol(rel['r_info_sym'])
            self.static[rel['r_offset']] = (rel['r_info_type'], rel['r_addend'],
                                           sym['st_value'], sym.name)

    def read(self, va, length):
        offset, = [p + va - a for a, b, p in self.segments if a <= va and va + length <= b]
        return self.data[offset:offset + length]

    def plt(self, va):
        code = self.read(va, 6)
        require(code[:2] == b'\xff\x25', 'PLT instruction')
        slot = va + 6 + struct.unpack_from('<i', code, 2)[0]
        require(self.dynamic[slot] == (7, '_Unwind_Resume'), 'PLT import')
        return slot

    def descriptor(self, va):
        kind, ptr = self.dynamic[va]
        require(kind == 8, 'data pointer')
        size, line, col = struct.unpack('<QII', self.read(va + 8, 16))
        require(size <= 128, 'data length')
        return [self.read(ptr, size).decode(), size, line, col]


def fields(va, body):
    """Infer the required relocation class independently from each instruction."""
    result = {}
    consumed = 0
    for ins in MD.disasm(body, va):
        consumed += ins.size
        op = ins.operands[-1] if ins.operands else None
        if op and op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
            require(ins.mnemonic in ('call', 'mov', 'lea') and ins.disp_size == 4, 'RIP form')
            kind = 2 if ins.mnemonic == 'lea' else 9
            pos = ins.disp_offset
            dest = ins.address + ins.size + ins.disp
        elif (ins.group(cs.CS_GRP_CALL) or ins.group(cs.CS_GRP_JUMP)) and op.type == x86.X86_OP_IMM:
            dest = op.imm
            if va <= dest < va + len(body):
                continue
            require(ins.mnemonic == 'call' and ins.imm_size == 4, 'external edge')
            kind, pos = 4, ins.imm_offset
        else:
            continue
        require(pos + 4 == ins.size, 'unexpected trailing bytes')
        result[ins.address - va + pos] = kind, dest
    require(consumed == len(body), 'incomplete decode')
    return result


def bind(src, node, rel, actual, wanted):
    kind, add, sym_va, sym = rel
    require(kind == actual[0] == wanted[0], 'relocation kind')
    a, b = actual[1], wanted[1]
    result = dict(compiled=a, target=b)
    if kind == 9:
        expected, token = GOT[b]
        dynamic_kind = 6 if isinstance(expected, str) else 8
        require(node.dynamic[b] == (dynamic_kind, expected), 'target GOT')
        require(add == -4 and token in sym, 'compiled GOT symbol')
        linked = sym_va or sym
        require(src.dynamic[a] == (dynamic_kind, linked), 'compiled GOT')
        if dynamic_kind == 6:
            require(sym == expected, 'import name')
        else:
            require(src.functions[linked][0] == sym, 'GOT function')
        result.update(compiled_destination=linked, target_destination=expected, role=token)
    elif kind == 4 and b == 0x63f0a50:
        require(sym == '_Unwind_Resume' and add == -4, 'unwind symbol')
        result.update(compiled_slot=src.plt(a), target_slot=node.plt(b), role=sym)
    else:
        require(a == sym_va + add + 4, 'symbol and addend')
        if kind == 4:
            require(DIRECT[b] in src.functions[a][0], 'direct function')
            result.update(role=DIRECT[b])
        elif b == 0x44a79d:
            require(src.read(a, len(FORMAT)) == node.read(b, len(FORMAT)) == FORMAT,
                    'format literal')
            result.update(role='hash error format')
        else:
            require(b in (0x63f3c20, 0x64c34d0, 0x64c3960), 'unknown data')
            require(src.descriptor(a) == node.descriptor(b), 'string or location')
            result.update(role=node.descriptor(b))
    return result


def compare(src, node, va, start, size, built, native):
    require(len(built) == len(native) == size, 'extent')
    left, right = fields(va, built), fields(start, native)
    reloc = {p - va: r for p, r in src.static.items() if va <= p < va + size}
    require(reloc.keys() == left.keys() == right.keys(), 'field census')
    mask = set()
    rows = []
    for pos in sorted(reloc):
        k, add, _, sym = reloc[pos]
        dest = bind(src, node, reloc[pos], left[pos], right[pos])
        rows.append(dict(offset=pos, width=4, kind=k, addend=add, symbol=sym, **dest))
        mask.update(range(pos, pos + 4))
    diffs = [i for i in range(size) if built[i] != native[i]]
    require(set(diffs) <= mask, 'non-relocation difference')
    return dict(relocations=rows, raw_difference_offsets=diffs, unmasked=size-len(mask))


def controls(src, node, va, start, built, native):
    def flip(data, i):
        return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]

    def rejected(label, x=built, y=native):
        try:
            compare(src, node, va, start, len(built), x, y)
        except (ValueError, KeyError):
            return
        raise ValueError('control accepted: ' + label)

    rejected('opcode', y=flip(native, 0))
    rejected('truncation', x=built[:-1])
    offsets = fields(va, built)
    for pos in offsets:
        rejected('compiled redirect', x=flip(built, pos))
        rejected('target redirect', y=flip(native, pos))
    pos = next(iter(offsets))
    original = src.static[va + pos]
    try:
        src.static[va + pos] = (0, *original[1:])
        rejected('relocation type')
    finally:
        src.static[va + pos] = original
    return 3 + 2 * len(offsets)


def analyze(src, node):
    records, bodies = [], bytearray()
    for size, (role, width, starts) in {**FAMILY, 432: ('write_all_cold', None, [COLD])}.items():
        va, = [a for a, (name, n) in src.functions.items() if n == size and role in name
               and ('12root_writers' in name or '14write_all_cold' in name)]
        body = src.read(va, size)
        offset = len(bodies)
        bodies.extend(body)
        canonical = None
        for start in starts:
            require(start < 0x3d6b420, 'outside partition')
            native = node.read(start, size)
            result = compare(src, node, va, start, size, body, native)
            if canonical is None:
                canonical = result['relocations']
            require(canonical == result['relocations'], 'different twin destination')
            refs = [slot for slot, link in node.dynamic.items() if link == (8, start)]
            if start == 0x141a8c0:
                refs = [0x141b627, 0x141bee7]  # Verified by the two name comparisons.
            if start == COLD:
                refs = [0x64df4a8]
            require(refs, 'no target reference')
            if start == 0x141b610:
                require(0x64a61f0 in refs and node.read(0x64a61e0, 16) == struct.pack('<QQ',24,8),
                        'vtg descriptor')
            count = controls(src, node, va, start, body, native)
            records.append(dict(role=role, input_width=width, start=start, end=start+size,
                                target_fde=node.fdes[start, start+size], references=refs,
                                target_body_sha256=sha(native), source_offset=offset,
                                source_va=va, source_fde=src.fdes[va, va+size],
                                source_body_sha256=sha(body), symbol=src.functions[va][0],
                                controls_rejected=count, **result))
            print(f'{start:#x} {role} {width or ""} {size} bytes, {size-len(result["raw_difference_offsets"])} raw, '
                  f'{result["unmasked"]} unmasked equal, {len(canonical)} bound, {count} rejected')
    fallback = records.pop()
    return dict(target_sha256=SHA, records=records, supporting_fallback=fallback,
                bodies_sha256=sha(bodies)), bytes(bodies)


def build(where):
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
           '--bin', 'root-writers', '--', '-Clink-arg=-Wl,--emit-relocs,--no-relax']
    print(' '.join(cmd), flush=True)
    env = dict(os.environ, CARGO_HOME=str(where / 'home'), CARGO_TARGET_DIR=str(where / 'target'))
    subprocess.run(cmd, check=True, cwd=HERE, env=env)
    return (where / 'target/release/root-writers').read_bytes()


def replay(packet, result, blob, node, write):
    """Check original bytes and require the fresh dual-ELF proof at every field.

    Cargo path dependencies can change mangled hashes, section addends and
    linked addresses across checkout directories. Never reuse their operands.
    """
    binary = packet / 'bodies.bin'
    records = packet / 'records.json'
    if write:
        binary.write_bytes(blob)
        records.write_text(json.dumps(result, indent=2) + '\n')
    saved = binary.read_bytes()
    old = json.loads(records.read_bytes())
    require(old['target_sha256'] == SHA and len(saved) == len(blob), 'snapshot identity')
    if not write:
        pins = {name: digest for digest, name in
                (line.split() for line in (packet / 'MANIFEST.sha256').read_text().splitlines())}
        for path in (binary, records):
            require(sha(path.read_bytes()) == pins[path.name], 'changed snapshot ' + path.name)

    def bindings(row):
        return [(f['offset'], f['width'], f['kind'], f['target'], f.get('target_destination'),
                 f.get('target_slot'), f['role']) for f in row['relocations']]

    before = old['records'] + [old['supporting_fallback']]
    after = result['records'] + [result['supporting_fallback']]
    for row, live in zip(before, after, strict=True):
        require(bindings(row) == bindings(live), 'changed edge or literal')
        if 'start' not in row:
            continue  # The date packet stores only the main body.
        for key in ('start', 'end', 'target_fde', 'target_body_sha256', 'source_offset',
                    'input_width', 'role', 'references', 'path', 'controls_rejected', 'unmasked'):
            require(row.get(key) == live.get(key), 'changed ' + key)
        start, end = row['start'], row['end']
        off = row['source_offset']
        body = saved[off:off+end-start]
        require(sha(body) == row['source_body_sha256'], 'recorded source hash')
        require(fields(row['source_va'], body) ==
                {r['offset']: (r['kind'], r['compiled']) for r in row['relocations']},
                'recorded operands')
        mask = {p for f in row['relocations'] for p in range(f['offset'], f['offset']+4)}
        native = node.read(start, end-start)
        diff = [i for i in range(len(body)) if body[i] != native[i]]
        require(diff == row['raw_difference_offsets'] and set(diff) <= mask, 'raw differences')
        require(all(body[i] == blob[off+i] for i in range(len(body)) if i not in mask),
                'changed non-relocation byte')
    print('recorded raw bodies identical:', saved == blob, 'destination-qualified replay passed')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = TARGET.read_bytes()
    require(sha(target) == SHA, 'wrong #115 image')
    print(HERE.name, SHA, flush=True)
    node = Image(target, target=True)
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        first, second = [build(Path(tmp) / s) for s in ('one', 'two')]
        print('two build hashes', sha(first), sha(second))
        require(first == second, 'two builds differ')
        result, bodies = analyze(Image(first), node)
    replay(HERE, result, bodies, node, args.write)
    print('verified', len(result['records']), 'first-party windows and one unregistered fallback')


if __name__ == '__main__':
    main()
