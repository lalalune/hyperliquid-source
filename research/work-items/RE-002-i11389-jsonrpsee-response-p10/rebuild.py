"""jsonrpsee-types 0.26.1 response writers into jsonrpsee-core 0.26.1's BoundedWriter (serde_json 1.0.152), compared with node #115.

Without arguments: replay bodies.bin and comparison.json against the target.
--build DIR compiles the harness and searches the target functions that no other packet holds; the
result must equal the stored record. With --write it replaces the record and registers the windows.

Result types in the harness module standin stand in for target types whose identity is not claimed here.
Their callees are recorded, not compared.
"""
import argparse
import collections
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'RE-002-i3929-json-collect-seq-p10'))

from json_seq_elf import PC32, SHA, Image, Objects, blank
from byte_progress import compare, digest, load_registry, require

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / 'research/byte-windows/dep-jsonrpsee-response.json'
TRIPLE = 'x86_64-unknown-linux-gnu'
PREFIX = 'node115-jsonrpsee-response-'
PLT32, GOT_KINDS = 4, (9, 41, 42)
NAMES = {}
STAND_IN = re.compile(r'jsonrpsee_response_p10::(standin|sc)::')
ROLES = ('got', 'location', 'bytes', 'data', 'callee', 'library', 'stand-in', 'plt')


def tail(path):
    """src/ser.rs for any checkout of a crate."""
    return path[path.rindex('/src/') + 1:] if '/src/' in path else path


def clean(symbol):
    """Demangled symbol; crate hashes, local suffixes and the instantiating crate are dropped."""
    if symbol not in NAMES:
        demangle([symbol])
    return NAMES[symbol]


def demangle(symbols):
    plain = [re.sub(r'\.llvm\.\d+', '', s) for s in symbols]
    out = subprocess.run(['c++filt'], input='\n'.join(plain) + '\n', capture_output=True, text=True, check=True).stdout.splitlines()
    NAMES.update((s, re.sub(r'\[[0-9a-f]+\]', '', line)) for s, line in zip(symbols, out, strict=True))


def section_of(image, address):
    '''Output section of a relocated constant (a vtable); its contents are not compared.'''
    return next((s['name'] for s in image.sections if s['address'] and s['address'] <= address < s['address'] + s['size']), None)


def jump_table(image, address, start, end):
    """Number of leading i32 entries of a .rodata jump table at address whose targets lie inside [start, end)."""
    import struct
    count = 0
    while True:
        (rel,) = struct.unpack('<i', image.at(address + 4 * count, 4))
        if not start <= address + rel < end:
            return count
        count += 1


def used_length(code, offset):
    """Length immediate that follows a lea of a string piece (mov ecx|edx, imm within the next two instructions).

    LLVM merges string pieces into one constant in our object; only the bytes the code passes on are compared.
    A constant read in place (pcmpeqb xmm, xmmword ptr [rip + d], for one) is compared over the operand width.
    """
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(md.disasm(code, 0))
    for i, insn in enumerate(insns):
        if insn.address <= offset < insn.address + insn.size and insn.mnemonic != 'lea':
            for width, word in ((16, 'xmmword ptr [rip'), (8, 'qword ptr [rip'), (4, 'dword ptr [rip')):
                if word in insn.op_str:
                    return width
        if insn.address <= offset < insn.address + insn.size and insn.mnemonic == 'lea':
            for nxt in insns[i + 1:i + 3]:
                if nxt.mnemonic == 'mov' and nxt.op_str.split(',')[0] in ('ecx', 'edx'):
                    try:
                        return int(nxt.op_str.split(',')[1], 0)
                    except ValueError:
                        return None
    return None


def check(image, objects, name, start):
    """Compare one compiled function with the target function at start and bind every operand.

    The node keeps several local copies of some library functions (itoa's u64 writer, for one), so
    one symbol may have several destinations, but only where each holds the code of that symbol.
    """
    body, rows = objects.functions[name]
    require(compare(body, image.body(start), [f for f, _ in rows])['relocation_qualified'], 'code differs')
    bound, seen = [], {}
    for field, (kind, value) in objects.operands(name):
        require(field['kind'] in (PC32, PLT32) + GOT_KINDS and field['addend'] == -4, 'relocation kind')
        address = image.operand(start, field)
        row = dict(offset=field['offset'], address=hex(address))
        if field['kind'] in GOT_KINDS:
            slot = image.slots.get(address)
            require(slot is not None and kind == 'symbol', 'GOT slot')
            require(isinstance(slot, int) or slot == value, 'dynamic symbol')
            row.update(role='got', value=hex(slot) if isinstance(slot, int) else slot, symbol=value)
            address = slot
        elif kind == 'location':
            theirs = image.location(address)
            require([tail(theirs[0])] + theirs[1:] == [tail(value[0])] + value[1:], 'panic location')
            row.update(role='location', value=theirs)
        elif kind == 'bytes':
            want = bytes.fromhex(value)
            used = used_length(image.body(start), field['offset'])
            if used is not None and used < len(want):
                want = want[:used]
            elif used is None:
                # serde_json's bool writer passes b"true" or b"false" and computes the length (4 or 5) from the
                # value, so no length immediate follows the lea; compare exactly that word.
                word = next((w for w in (b'false', b'true') if want.startswith(w)), None)
                if word is not None:
                    want = want[:len(word)]
            require(want and image.at(address, len(want)) == want, 'constant')
            row.update(role='bytes', value=want.hex())
        elif kind == 'data':
            section = section_of(image, address)
            if section == '.rodata':
                entries = jump_table(image, address, start, start + len(image.body(start)))
                require(entries >= 2, 'data section')
                row.update(role='data', value=section, jump_table_entries=entries)
            else:
                require(section == '.data.rel.ro', 'data section')
                row.update(role='data', value=section)
        else:
            require(kind == 'symbol', 'operand ' + kind)
            if address not in image.ends:
                require(bool(re.search('memcpy|bcmp|_Unwind_Resume', value)), 'callee start')
                row.update(role='plt', symbol=value)
            elif STAND_IN.search(clean(value)) or value not in objects.functions:
                row.update(role='stand-in' if STAND_IN.search(clean(value)) else 'library', symbol=value, bytes=image.ends[address] - address)
            else:
                theirs, (ours, inner) = image.body(address), objects.functions[value]
                inner = [f for f, _ in inner]
                row.update(role='callee', symbol=value, bytes=len(theirs),
                           same_code=len(ours) == len(theirs) and blank(ours, inner) == blank(theirs, inner))
                require(row['same_code'] or 'itoa::' not in clean(value), 'integer writer')
        if kind == 'symbol':
            copies = seen.setdefault(clean(value), {})
            copies[address] = row.get('same_code')
            require(len(copies) == 1 or all(copies.values()), 'one symbol, two destinations')
        bound.append(row)
    places = [a for copies in seen.values() for a in copies]
    require(len(set(places)) == len(places), 'two symbols, one destination')
    return bound


def build(directory, reuse):
    if reuse:
        return Objects(directory / TRIPLE / 'release/deps')
    require(not directory.exists() or not any(directory.iterdir()), f'{directory} must be new or empty')
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory.resolve()),
               RUSTFLAGS=f'-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix={ROOT}=/src')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', TRIPLE, '--manifest-path',
                    str(HERE / 'harness/Cargo.toml')], check=True, env=env)
    return Objects(directory / TRIPLE / 'release/deps')


def relevant(name):
    return 'BoundedWriter' in clean(name) and ('serialize_entry' in clean(name) or 'serialize_field' in clean(name) or 'Response<' in clean(name))


def search(image, objects, taken):
    """Best candidate per free target function: the one with the most callees of equal code."""
    free = collections.defaultdict(list)
    for start, end in image.ends.items():
        if start not in taken:
            free[end - start].append(start)
    text = next(s for s in image.sections if s['name'] == '.text')
    found, refused = {}, collections.Counter()
    demangle(sorted(objects.functions))
    for name in sorted(objects.functions):
        body, rows = objects.functions[name]
        if len(body) < 128 or not relevant(name):
            continue
        fields = [f for f, _ in rows]
        code = blank(body, fields)
        for start in free.get(len(body), ()):
            if not text['address'] <= start < text['address'] + text['size'] or blank(image.body(start), fields) != code:
                continue
            try:
                bound = check(image, objects, name, start)
            except ValueError as error:
                refused[f'{start:#x} {error}'] += 1
                continue
            rank = sum({True: 1, False: -1, None: 0}[r.get('same_code')] for r in bound)
            old = found.get(start)
            if old is None or rank > old[0]:
                found[start] = (rank, name, bound, (old[3] if old else 0) + 1)
            else:
                found[start] = (*old[:3], old[3] + 1)
    lost = sorted({r.split()[0] for r in refused} - {hex(s) for s in found})
    print('targets refused by the operand check:', lost)
    print('reasons:', dict(collections.Counter(r.split(' ', 1)[1] for r in refused if r.split()[0] in lost)))
    return found


def record(image, objects, found):
    code, placed, records = bytearray(), {}, []
    for start, (_, name, bound, count) in sorted(found.items()):
        body, rows = objects.functions[name]
        if body not in placed:
            placed[body] = len(code)
            code += body
        fields = [f for f, _ in rows]
        for row in bound:
            if 'symbol' in row:
                row['symbol'] = clean(row['symbol'])
        linked = image.body(start)
        records.append(dict(start=start, end=start + len(body), source_offset=placed[body], source_body_sha256=digest(body),
                            target_body_sha256=digest(linked), symbol=clean(name), equal_candidates=count,
                            raw_equal_bytes=compare(body, linked, fields)['raw_equal_bytes'], relocations=fields, operands=bound))
    return bytes(code), records


def replay(image, code, report):
    """Recheck the stored record against the target, with byte, start and operand controls."""
    require(report['bodies_sha256'] == digest(code) and report['target_sha256'] == SHA, 'stored digests')
    total, controls = collections.Counter(), collections.Counter()
    for r in report['records']:
        start, size, fields = r['start'], r['end'] - r['start'], r['relocations']
        body = code[r['source_offset']:r['source_offset'] + size]
        linked = image.body(start)
        require(digest(body) == r['source_body_sha256'] and digest(linked) == r['target_body_sha256'] and len(linked) == size, 'extent')
        metrics = compare(body, linked, fields)
        require(metrics['relocation_qualified'] and metrics['raw_equal_bytes'] == r['raw_equal_bytes'], 'code differs')
        for field, row in zip(fields, r['operands'], strict=True):
            address = image.operand(start, field)
            require(field['offset'] == row['offset'] and hex(address) == row['address'], 'operand')
            if row['role'] == 'got':
                slot = image.slots[address]
                require((hex(slot) if isinstance(slot, int) else slot) == row['value'], 'GOT slot')
            elif row['role'] == 'location':
                require(image.location(address) == row['value'], 'panic location')
            elif row['role'] == 'data':
                require(section_of(image, address) == row['value'], 'data section')
                if 'jump_table_entries' in row:
                    require(jump_table(image, address, start, start + size) == row['jump_table_entries'], 'jump table')
            elif row['role'] == 'bytes':
                want = bytes.fromhex(row['value'])
                require(image.at(address, len(want)) == want, 'constant')
            elif 'bytes' in row:
                require(image.ends[address] - address == row['bytes'], 'callee extent')
            total[row['role']] += 1
        for i in (0, len(linked) // 2, len(linked) - 1):
            if not any(f['offset'] <= i < f['offset'] + 4 for f in fields):
                changed = linked[:i] + bytes([linked[i] ^ 1]) + linked[i + 1:]
                require(not compare(body, changed, fields)['relocation_qualified'], 'flipped bit accepted')
                controls['flipped bits refused'] += 1
        for step in (-1, 1):
            require(not compare(body, image.at(start + step, size), fields)['relocation_qualified'], 'shifted start accepted')
            controls['shifted starts refused'] += 1
        for i in range(len(fields)):
            controls['omitted relocations refused'] += not compare(body, linked, fields[:i] + fields[i + 1:])['relocation_qualified']
        total['functions'] += 1
        total['size'] += size
        total['raw'] += r['raw_equal_bytes']
    print('target', SHA)
    print('functions', total['functions'], 'bytes', total['size'], 'distinct bodies', len({r['source_offset'] for r in report['records']}),
          'raw-equal bytes', total['raw'])
    print('operands', {k: total[k] for k in ROLES if total[k]})
    same = collections.Counter(o['same_code'] for r in report['records'] for o in r['operands'] if 'same_code' in o)
    print('compared callees with equal code', same[True], 'with other code', same[False])
    print('controls', dict(controls))


ELEMENTS = {
    0x260b1d0: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T = alloy-primitives 1.7.3 FixedBytes<32> (B256); the result member is the out-of-line serialize_entry::<str, Cow<FixedBytes<32>>> 0x2595d80',
    0x260aba0: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T = Option<X>, X a 0x3c0-byte value with interior mutability whose serialize is the out-of-line call 0x299e250 (registered as <Block as Serialize>::serialize; the harness uses a stand-in with a Cell field)',
    0x260afa0: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T = Option<Vec<X>>, sequence written by the out-of-line collect_seq 0x255bc60 (Vec of 560-byte elements, element writer 0x22e0590; X not identified, stand-in element)',
    0x260b360: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T = a 0x80-byte struct whose serialize is the out-of-line call 0x22e0850; 0x22e0850 writes the keys gasUsedRatio and blobGasUsedRatio through two calls of a Vec<f64> entry writer 0x25a0a10, which fits alloy-rpc-types-eth FeeHistory (inferred from those strings and the size, not compiled; the harness uses a derived stand-in)',
    0x260bf60: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T = Option<X>, X the 560-byte element of 0x255bc60 (serialize 0x22e0590; X holds interior mutability and is not identified; stand-in with a Cell field)',
    0x260a260: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T = ruint 1.18.0 Uint<256, 4> (alloy U256; value writer inlined)',
    0x260a4e0: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T = alloy-primitives 1.7.3 Bytes (const_hex encode_inner 0x2a315b0)',
    0x260a740: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T = Option<X>, X a 0x240-byte value whose serialize is the out-of-line call 0x299db20 (X not identified; the harness uses a stand-in of that size)',
    0x260a990: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T = bool',
    0x260adb0: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T = String',
    0x260b560: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T = Option<Vec<X>>, X as in 0x260a740 (element serialize 0x299db20; X not identified; stand-in element)',
    0x260b840: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T = Option<ruint 1.18.0 Uint<256, 4>>',
    0x260baf0: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T = ruint 1.18.0 Uint<64, 1> (alloy U64)',
    0x260bd60: 'jsonrpsee-types 0.26.1 Response<T>::serialize::<&mut serde_json 1.0.152 Serializer<&mut jsonrpsee-core 0.26.1 BoundedWriter>> (jsonrpc, id and result members inlined; Id::serialize 0x2d11010 and the error member 0x260cb30 out of line) with T whose serialize is the out-of-line call 0x25bd2a0 (registered as <Vec<Log> as Serialize>::serialize; the harness compiles T = Vec<String>, which differs only in that callee)',
    0x260cb30: 'serde_json 1.0.152 Compound::serialize_field::<ErrorObject> (serialize_entry::<str, jsonrpsee-types 0.26.1 ErrorObject> inlined) into jsonrpsee-core 0.26.1 BoundedWriter (the error member of a JSON-RPC response; ErrorObject::serialize inlined)',
}


def windows(report):
    out = []
    for index, r in enumerate(report['records']):
        start = r['start']
        out.append(dict(
            id=f'{PREFIX}{start:x}', component='foundation', dependency='vendored-crates', target='node115', start=start, end=r['end'],
            label=f'{ELEMENTS[start]} ({start:#x})',
            target_body_sha256=r['target_body_sha256'], source_kind='published-crate rebuild',
            source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=r['source_offset'], length=r['end'] - start, body_sha256=r['source_body_sha256']),
            boundary_basis='Complete #115 .text FDE; whole STT_FUNC of a rustc 1.95.0 ThinLTO build',
            evidence=f'{REL}/comparison.json', relocations=dict(path=f'{REL}/comparison.json', pointer=['records', index, 'relocations'])))
    return out


def lines(report):
    """JSON text with one record per line."""
    head = json.dumps({k: v for k, v in report.items() if k != 'records'}, separators=(',', ':'))[:-1]
    return head + ',"records":[\n' + ',\n'.join(json.dumps(r, separators=(',', ':')) for r in report['records']) + '\n]}\n'


def register(report):
    """Write the shard and pin the evidence in the registry index."""
    index = ROOT / 'research/byte-windows.json'
    registry = json.loads(index.read_text(encoding="utf-8"))
    shard = SHARD.relative_to(ROOT).as_posix()
    if shard not in registry['shards']:
        registry['shards'].append(shard)
    for name in ('bodies.bin', 'comparison.json'):
        registry['evidence_sha256'][f'{REL}/{name}'] = digest((HERE / name).read_bytes())
    indent = 2 if index.read_text(encoding="utf-8").startswith('{\n') else None
    index.write_text(json.dumps(registry, indent=indent, separators=None if indent else (',', ':')) + '\n', encoding="utf-8")
    SHARD.write_text(json.dumps(dict(schema_version=1, windows=windows(report)), separators=(',', ':')) + '\n', encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path)
    parser.add_argument('--reuse', action='store_true', help='search the objects of a finished --build DIR')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = Image((ROOT / 'artifacts/node/115/hl-node').read_bytes())
    if args.build:
        taken = {w['start'] for w in load_registry(ROOT)['windows'] if w['target'] == 'node115' and not w['id'].startswith(PREFIX)}
        objects = build(args.build, args.reuse)
        code, records = record(image, objects, search(image, objects, taken))
        report = dict(schema_version=1, target_sha256=SHA, bodies_sha256=digest(code), toolchain='rustc 1.95.0', records=records)
        text = lines(report)
        if args.write:
            (HERE / 'bodies.bin').write_bytes(code)
            (HERE / 'comparison.json').write_text(text, encoding="utf-8")
            register(report)
        else:
            require((HERE / 'bodies.bin').read_bytes() == code and (HERE / 'comparison.json').read_text(encoding="utf-8") == text, 'rebuild differs')
            print('rebuild equals the stored record')
    replay(image, (HERE / 'bodies.bin').read_bytes(), json.loads((HERE / 'comparison.json').read_text(encoding="utf-8")))


if __name__ == '__main__':
    main()
