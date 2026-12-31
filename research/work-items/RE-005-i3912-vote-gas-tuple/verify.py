"""Rebuild the buffered GasAuctionChange field of the #115 VoteGlobalAction F tuple."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-010-alt-action-serializers'
sys.path.insert(0, str(BASE))
import rebuild as lib  # noqa: E402
from byte_progress import compare, digest, require  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BIN, DOC = HERE / 'bodies.bin', HERE / 'comparison.json'
SIZE = 1360
START = 0x4675050
CALLER = 0x46bd4e0
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def source_functions(out):
    release = out / 'x86_64-unknown-linux-gnu/release'
    linked, = [p for p in (release / 'deps').glob('shared-*') if p.samefile(release / 'shared')]
    functions, shared = defaultdict(list), {}
    for path in sorted(linked.parent.glob(linked.name + '.*.o')):
        entries, objects = lib.read_object(path)
        for name, code, refs in entries:
            functions[name].append((path, code, refs))
        shared.update(objects)
    return functions, shared


def frame_bytes(blob, start):
    return blob[start:start + 4 + struct.unpack_from('<I', blob, start)[0]]


def unwind(path, name, image, frame):
    with path.open('rb') as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name('.symtab')
        sym, = syms.get_symbol_by_name(name)
        idx = sym['st_shndx']
        require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0
                and sym['st_size'] == elf.get_section(idx)['sh_size'] == SIZE, 'complete source function')
        rows = [(r['r_offset'], syms.get_symbol(r['r_info_sym'])['st_shndx'])
                for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
                if r['r_info_type'] == 2 and r['r_addend'] == 0]
        pc, = [off for off, section in rows if section == idx]
        section, = [elf.get_section(n) for off, n in rows if off == pc + 9]
        src = frame_bytes(elf.get_section_by_name('.eh_frame').data(), pc-8)
        dst = frame_bytes(image.data, frame['fde'])
        require(src[12:17] == dst[12:17] == struct.pack('<IB', SIZE, 4)
                and src[21:].rstrip(b'\0') == dst[21:].rstrip(b'\0'), 'CFI programs')
        lsda = section.data()
        require(section.name == '.gcc_except_table.' + name and len(lsda) == 128
                and lsda == image.at(frame['lsda'], len(lsda)), 'exception table')
        return dict(source_cfi=src[21:].rstrip(bytes(1)).hex(), target_fde=dst.hex(), lsda_bytes=lsda.hex())


def validate_body(addr, source, raw, fields, destinations):
    require(len(source) == len(raw) == SIZE, 'extent')
    metrics = compare(source, raw, fields)
    require(metrics['relocation_qualified'], 'non-relocation bytes')
    for d, dest in zip(fields, destinations, strict=True):
        off = d['offset']
        require(addr + off + 4 + struct.unpack_from('<i', raw, off)[0] == dest, 'redirected operand')
    return metrics


def dynamic_references(image):
    require(image.at(0x63f0a50, 2) == bytes.fromhex('ff25')
            and image.operand(0x63f0a50, 2) == 0x64ee178, 'resume PLT thunk')
    with lib.NODE.open('rb') as f:
        elf = ELFFile(f)
        dynamic = elf.get_section_by_name('.rela.dyn').data()
        require((0x64df4c0, 8, 0x1680cab) in lib.rows(dynamic), 'panic pointer')
        slot, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
                 if r['r_offset'] == 0x64ee178]
        require(slot['r_info_type'] == 7 and elf.get_section_by_name('.dynsym').get_symbol(
                slot['r_info_sym']).name == '_Unwind_Resume', 'resume jump slot')


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError('accepted altered input')


def inputs():
    files = [HERE / name for name in ('build.sh', 'model.patch', 'verify.py')]
    files += [BASE / 'rebuild.py', HERE.parent / 'RE-010-i3912-action-serializers-rmp0814/harness/Cargo.lock',
              ROOT / 'src/node115-db/vendor/rmp-0.8.14/src/encode/mod.rs',
              ROOT / 'src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs',
              ROOT / 'src/node-runtime/vendor/serde-1.0.229/src/private/ser.rs']
    for tree in (BASE / 'harness', ROOT / 'src/node115-alt-trading-action-serialize'):
        files += [tree / 'Cargo.toml', *sorted((tree / 'src').rglob('*.rs'))]
    hashes = {str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in files}
    # Bind the three files that changed across tested source inputs as a group.
    # Mixing an earlier types.rs or rebuild.py with the later hex.rs is untested.
    old_hex = '74812a8c80dc1d4703fd08019b0fe2b4278d822e40104b6a3d149d535c61a915'
    new_hex = '32279c5660893d24c39ea5c6a0a8a9d46f49a36a69fd1c095cf825f764441650'
    variants = {
        '7f21f18d2f': [
            'dd03b7c3a6db4845c64c97e167222c0f2fcdfec4237585afe8aeebdcc9bf200e',
            '3cba0d5126b39b3a4b7c384b60fcf6781bb2d3cae030014fd65d3fabc80df598',
            old_hex,
        ],
        '1895f8c2f3': [
            'bf2afc53c2f96444694d8d5a6cece13663aed4893d0d6a94f83e4b2eb4082937',
            'b0bd223261cb6c2e190e51b52b31c424845120484dfb9ccdfa9a2ade69006b87',
            old_hex,
        ],
        '3ec973d625': [
            'bf2afc53c2f96444694d8d5a6cece13663aed4893d0d6a94f83e4b2eb4082937',
            'b0bd223261cb6c2e190e51b52b31c424845120484dfb9ccdfa9a2ade69006b87',
            new_hex,
        ],
    }
    group = ['src/node115-alt-trading-action-serialize/src/types.rs',
             'research/work-items/RE-010-alt-action-serializers/rebuild.py',
             'src/node115-alt-trading-action-serialize/src/hex.rs']
    require([hashes.pop(path) for path in group] in variants.values(), 'unverified input combination')
    return dict(shared=hashes, paths=group, tested=variants)


SLOTS = {
    0x64e5f90: (0x43bbb80, 'grow_one'),
    0x64e5f98: (0x43bc0c0, 'grow_one'),
    0x64df480: (0x6355830, '_rjem_malloc'),
    0x64df490: (0x141e251, 'handle_alloc_error'),
    0x64df498: (0x141e264, 'handle_error'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
}
KEYS = ['D', 'GasAuctionChange', 'GasAuctionChangeParams', 'd', 's', 'i', 'm', 'E']


def caller(image):
    start = 0x46be4d1
    table = 0x7d73ac
    require(len(image.body(CALLER)) == 7861
            and table + struct.unpack('<i', image.at(table + 4*30, 4))[0] == start, 'F arm')
    require(image.at(image.operand(start, 3), 1) == b'F', 'tuple name')
    block = image.at(start, 0x46be551 - start)
    calls = [(i.address, int(i.op_str, 16)) for i in MD.disasm(block, start) if i.mnemonic == 'call']
    require(calls == [(0x46be4e2, 0x471cb10), (0x46be52d, 0x4675d80), (0x46be53e, START)],
            'tuple constructor, GasAuctionName and GasAuctionChange')
    require(image.at(0x46be532, 12) == bytes.fromhex('4883c308488d7c24084889de'), 'payload at +8')
    return dict(start=CALLER, table=table, arm=start, block=block.hex(), calls=[list(c) for c in calls])


def linked_sizes(folder, name, refs, body):
    binary = folder / 'x86_64-unknown-linux-gnu/release/shared'
    with binary.open('rb') as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name('.symtab')
        fn, = syms.get_symbol_by_name(name)
        section = elf.get_section(fn['st_shndx'])
        off = fn['st_value'] - section['sh_addr']
        linked = section.data()[off:off+fn['st_size']]
        linked_score = compare(body, linked, [d for d, _ in refs])
        require(linked_score['relocation_qualified'], 'linker changed function outside RELAs')
        sizes = {}
        for d, (typ, value) in refs:
            if d['kind'] == 9:
                sym, = syms.get_symbol_by_name(value)
                sizes[value] = sym['st_size']
        print(folder.name, 'linked VA', hex(fn['st_value']), digest(linked),
              linked_score['raw_equal_bytes'], 'object/linked bytes equal raw')
        return sizes


def data_replay(image, strings):
    require([s for _, s in strings] == KEYS, 'names and field order')
    for off, name in strings:
        require(lib.refers(image, START, off, ('bytes', name.encode().hex())), 'payload literal')


def helpers(image, obj, functions, refs, sizes):
    calls = {}
    for d, (typ, value) in refs:
        if d['kind'] == 2:
            continue
        off = d['offset']
        dst = image.operand(START, off)
        if dst in SLOTS:
            require(d['kind'] == 9 and SLOTS[dst][1] in value, 'GOT symbol')
            dst = SLOTS[dst][0]
        elif dst == 0x63f0a50:
            require(value == '_Unwind_Resume', 'external')
            continue
        else:
            require(d['kind'] == 4 and typ == 'symbol', 'direct call')
        if value in calls:
            require(calls[value]['start'] == dst, 'callee binding')
            calls[value]['sites'].append(off)
            continue
        target = image.body(dst)
        entry = calls[value] = dict(start=dst, symbol=lib.short(value), sites=[off],
                                    target_sha256=digest(target), target_size=len(target))
        records = [r for r in functions[value] if r[0] == obj] or functions[value]
        if not records:
            require(dst in (0x43bbb80, 0x43bc0c0, 0x6355830, 0x635de30), 'missing helper')
            entry['source_size'] = sizes[value]
            continue
        (_, code, fields), = records
        mask = [x for x, _ in fields]
        entry.update(source_size=len(code), source_sha256=digest(code), relocations=mask,
                     comparison=compare(code, target, mask))
        require(entry['comparison']['relocation_qualified'], 'helper code differs')
    require(len(set(h['start'] for h in calls.values())) == len(calls) == 13, 'distinct callee count')
    return list(calls.values())


def analyze(image, frame, folder):
    functions, shared = source_functions(folder)
    name, = [n for n, values in functions.items() if 'SerializeTupleVariantAsMapValue' in n
             and 'serialize_field' in n and any(len(body) == SIZE for _, body, _ in values)]
    (obj, body, refs), = functions[name]
    (caller_name, caller_size, field), = [
        (n, len(code), d['offset']) for n, values in functions.items()
        for _, code, relocs in values for d, what in relocs if what == ('symbol', name)
        and d['kind'] == 4 and code[d['offset']-1] == 0xe8]
    require('VoteGlobalAction' in caller_name, 'source caller')
    print(folder.name, 'VoteGlobalAction bytes', caller_size, 'call field', hex(field),
          'tuple symbol suffix', name.split('17h')[-1], digest(body))
    sizes = linked_sizes(folder, name, refs, body)
    raw = image.body(START)
    fields, destinations, strings = [], [], []
    for d, ref in refs:
        off, k = d['offset'], d['kind']
        require(d['width'] == 4 and d['addend'] == -4 and body[off:off+4] == bytes(4), 'RELA')
        fields.append(d)
        destinations.append(image.operand(START, off))
        if k == 2:
            what = shared.get(ref[1], ref) if ref[0] == 'symbol' else ref
            require(what[0] == 'bytes', 'string bytes')
            strings.append([off, bytes.fromhex(what[1]).decode()])
        else:
            require(ref[0] == 'symbol' and (k == 4 and body[off-1] == 0xe8
                    or k == 9 and body[off-2:off] == b'\xff\x15'), 'call relocation')
    data_replay(image, strings)
    metrics = validate_body(START, body, raw, fields, destinations)
    record = dict(**frame, symbol=lib.short(name), source_caller=lib.short(caller_name),
                  target_caller=caller(image), unwind=unwind(obj, name, image, frame),
                  source_body_sha256=digest(body), target_body_sha256=digest(raw),
                  relocations=fields, destinations=destinations, strings=strings,
                  helpers=helpers(image, obj, functions, refs, sizes), **metrics)
    return record, body


def check_slots(dynamic):
    for slot, (target, _) in SLOTS.items():
        require(dynamic.get(slot) == target, 'dynamic relocation')


def replay(image, frame, row, body):
    raw = image.body(START)
    require(all(row[k] == val for k, val in frame.items()) and row['end'] == START+SIZE, 'FDE')
    require(row['target_caller'] == caller(image), 'arm F')
    require(row['source_body_sha256'] == digest(body) and row['target_body_sha256'] == digest(raw), 'hashes')
    fields, dsts = row['relocations'], row['destinations']
    check = validate_body(START, body, raw, fields, dsts)
    require(all(row[k] == v for k, v in check.items()) and check['raw_equal_bytes'] == 1210
            and check['non_relocation_bytes'] == 1204, 'comparison')
    require(Counter(x['kind'] for x in fields) == {2: 8, 4: 14, 9: 17}, 'field counts')
    data_replay(image, row['strings'])
    dst = frame_bytes(image.data, frame['fde'])
    cfi = row['unwind']
    require(dst.hex() == cfi['target_fde'] and dst[21:].rstrip(bytes(1)).hex() == cfi['source_cfi']
            and image.at(frame['lsda'], 128).hex() == cfi['lsda_bytes'], 'unwind replay')
    with lib.NODE.open('rb') as f:
        dyn = ELFFile(f).get_section_by_name('.rela.dyn').data()
        dynamic = {k: val for k, typ, val in lib.rows(dyn) if typ == 8 and k in SLOTS}
    check_slots(dynamic)
    by_site = {d['offset']: dynamic.get(v, v) for d, v in zip(fields, dsts, strict=True)}
    seen = set()
    for h in row['helpers']:
        require(all(by_site[off] == h['start'] for off in h['sites'])
                and digest(image.body(h['start'])) == h['target_sha256'], 'helper')
        seen.update(h['sites'])
    require(seen == {d['offset'] for d, v in zip(fields, dsts, strict=True)
                     if d['kind'] != 2 and v != 0x63f0a50}, 'complete helper list')
    checked = [h for h in row['helpers'] if h.get('comparison', {}).get('relocation_qualified')]
    require(len(checked) == 9 and len(row['helpers']) == 13, 'helper bodies')
    for bad in [raw[:-1], raw+bytes(1), bytes([raw[0]^1])+raw[1:], image.body(0x4675d80)]:
        reject(validate_body, START, body, bad, fields, dsts)
    for f in fields:
        changed = bytearray(raw)
        changed[f['offset']] ^= 1
        reject(validate_body, START, body, changed, fields, dsts)
    for slot in SLOTS:
        bad = dynamic.copy()
        bad[slot] ^= 1
        reject(check_slots, bad)
    for i in range(len(KEYS)):
        strings = row['strings'].copy()
        strings[i] = [strings[i][0], '!']
        reject(data_replay, image, strings)
    print('0x4675050..0x46755a0', digest(body), '1210 / 1360 raw, 1204 / 1204 outside 39 RELAs')
    print('8 literals, 14 direct calls, 17 GOT calls, 7 slots, CFI and 128 LSDA bytes verified')
    print('9 / 13 non-PLT helper bodies agree outside their own RELAs')
    print('Rejected truncation, extension, opcode mutation, first tuple field,',
          '39 redirects, 7 GOT changes and 8 altered literals')


def candidate(row):
    evidence = str(DOC.relative_to(ROOT))
    window = dict(id='node115-aw-vote-gas-tuple-4675050', component='action-wire',
                  dependency='vendored-crates', target='node115',
                  label='VoteGlobalAction F, serde buffered GasAuctionChange tuple field',
                  start=START, end=START+SIZE, target_body_sha256=row['target_body_sha256'],
                  source_kind='Published serde 1.0.229 generic in Rust 1.95.0 ThinLTO action probe',
                  boundary_basis='Complete #115 FDE and STT_FUNC, CFI, LSDA, F tuple arm and literals',
                  evidence=evidence, source=dict(path=str(BIN.relative_to(ROOT)), encoding='binary',
                                                offset=0, length=SIZE, body_sha256=row['source_body_sha256']),
                  relocations=dict(path=evidence, pointer=['record', 'relocations']))
    return dict(schema_version=1, windows=[window])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=2, type=Path)
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--candidate', type=Path)
    args = parser.parse_args()
    require(not args.record or args.builds is not None, 'capture requires two builds')
    image = lib.Image(lib.NODE.read_bytes())
    require(digest(image.data) == SHA, 'target')
    print('RE-005 #3912 Linux x86-64 node #115', SHA)
    frame, = [f for f in lib.eh_frame_records(image.data)[1] if f['start'] == START]
    dynamic_references(image)
    if args.builds:
        first, second = args.builds
        require(not first.samefile(second), 'two build directories required')
        row, blob = analyze(image, frame, first)
        require((row, blob) == analyze(image, frame, second), 'object captures differ')
        print('Two clean builds agree on object body, fields, references, unwind and helper comparisons')
        compiler = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
        result = dict(target_sha256=SHA, compiler=compiler, inputs=inputs(), record=row)
        encoded = (json.dumps(result, separators=(',', ':'), sort_keys=True) + '\n').encode()
        if args.record:
            BIN.write_bytes(blob)
            DOC.write_bytes(encoded)
        require(encoded == DOC.read_bytes() and blob == BIN.read_bytes(), 'stale build capture')
    doc = json.loads(DOC.read_bytes())
    require(doc['target_sha256'] == SHA and doc['inputs'] == inputs(), 'provenance')
    replay(image, frame, doc['record'], BIN.read_bytes())
    if args.candidate:
        args.candidate.write_text(json.dumps(candidate(doc['record']), separators=(',', ':'), sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
