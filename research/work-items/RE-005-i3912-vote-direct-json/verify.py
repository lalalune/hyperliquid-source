"""RE-005 #3912. Check the untagged VoteGlobalAction pretty JSON writer at 0x46b9320."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-010-alt-action-serializers'
GAS = HERE.parent / 'RE-005-i3912-vote-gas-tuple'
sys.path.insert(0, str(BASE))
import rebuild as lib  # noqa: E402
from byte_progress import compare, digest, require  # noqa: E402

COMMON = runpy.run_path(str(GAS / 'verify.py'))
source_functions = COMMON['source_functions']
frame_bytes = COMMON['frame_bytes']
reject = COMMON['reject']
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE_COMMIT = '3ec973d625a1aced38545d4d46000651ed099323'
START, END, TABLE = 0x46b9320, 0x46bae39, 0x7d701c
SIZE = END - START
BIN, DOC = HERE / 'bodies.bin', HERE / 'comparison.json'
SHARDS = (
    'research/byte-windows/action-wire-i3912-direct-serializers.json',
    'research/byte-windows/dep-vendored-crates-06.json',
    'research/byte-windows/dep-vendored-crates-p12.json',
    'research/byte-windows/exact-copies-differing-callees.json',
    'research/byte-windows/fp-action-wire.json',
    'research/byte-windows/harness-rematch-02.json',
    'research/byte-windows/harness-units-b.json',
    'research/byte-windows/re-002-node115-state-tree-writers.json',
)


def inputs():
    paths = [HERE / 'build.sh', HERE / 'direct.patch', GAS / 'model.patch',
             BASE / 'rebuild.py', HERE.parent / 'RE-010-i3912-action-serializers-rmp0814/harness/Cargo.lock',
             ROOT / 'src/node115-db/vendor/rmp-0.8.14/src/encode/mod.rs',
             ROOT / 'src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs',
             ROOT / 'src/node-runtime/vendor/serde-1.0.229/src/private/ser.rs',
             ROOT / 'src/node-runtime/vendor/serde_core-1.0.229/src/ser/mod.rs',
             ROOT / 'src/node-runtime/vendor/serde_json-1.0.154/src/ser.rs']
    for tree in (BASE / 'harness', ROOT / 'src/node115-alt-trading-action-serialize'):
        paths.extend([tree / 'Cargo.toml', *sorted((tree / 'src').rglob('*.rs'))])
    return {str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in paths}


def incoming(image):
    rows = []
    for start, size, pc, reg, fail in [(0x3677840, 1017, 0x36779f2, 'rbx', 0x3677af7),
                                       (0x46216e0, 1867, 0x46219fd, 'r12', 0x4621d72)]:
        code = image.body(start)
        ops = {op.address: op for op in MD.disasm(code, start)}
        require(len(code) == size and ops[pc].mnemonic == 'call' and ops[pc].op_str == hex(START),
                'incoming FDE and call')
        require(ops[pc-3].mnemonic == 'mov' and ops[pc-3].op_str == 'rsi, ' + reg
                and ops[pc+5].mnemonic == 'test' and ops[pc+5].op_str == 'rax, rax'
                and ops[pc+8].mnemonic == 'jne' and ops[pc+8].op_str == hex(fail), 'error edge')
        item = dict(start=start, end=start+size, site=pc, failure=fail,
                    context=image.at(pc-16, 30).hex(), body_sha256=digest(code))
        if start == 0x3677840:
            for offset, ptr, key in [(0x38, 0x79cfe4, b'N'), (0x158, 0x79cfe3, b'Q')]:
                load = ops[start+offset]
                call = ops[start+offset+15]
                require(load.mnemonic == 'lea' and load.address + load.size + load.disp == ptr
                        and image.at(ptr, 1) == key and call.mnemonic == 'call'
                        and call.op_str == '0x46708b0', 'N and Q key loads')
            require(image.at(pc-17, 6) == bytes.fromhex('66c704303a20'), 'colon and space')
            item['keys'] = ['N', 'Q']
        rows.append(item)
    return rows


def source_route(functions):
    """Start from the two pretty roots. Do not select a body by size or similarity."""
    routes, names = [], []
    for root, endings in [('vote_rows', ['11collect_map']),
                          ('pretty_votes', ['11collect_seq', '..Pending$GT$9serialize', '15serialize_entry'])]:
        name, = [n for n in functions if lib.short(n) == f'_ZN6shared{len(root)}{root}']
        route = []
        for suffix in endings + ['..vote_global..VoteGlobalAction$GT$9serialize']:
            (_, code, refs), = functions[name]
            calls = [(d, v) for d, (kind, v) in refs if kind == 'symbol' and lib.short(v).endswith(suffix)]
            if suffix == '15serialize_entry':
                n, q = [d['offset'] for d, (t, v) in refs if t == 'bytes']
                require(len(calls) == 2 and n < calls[0][0]['offset'] < q < calls[1][0]['offset'],
                        'N then Q entry calls')
                calls = calls[1:]
            nxt, = {v for d, v in calls}
            for d, _ in calls:
                off = d['offset']
                require(d['kind'] == 4 and d['addend'] == -4 and code[off-1] in (0xe8, 0xe9)
                        and code[off:off+4] == bytes(4), 'source call')
            if '..Pending$GT$9serialize' in name:
                require([bytes.fromhex(v) for _, (t, v) in refs if t == 'bytes'] == [b'N', b'Q'],
                        'source record keys')
            route.append([lib.short(name), [d['offset'] for d, _ in calls]])
            name = nxt
        routes.append(route)
        names.append(name)
    require(names[0] == names[1], 'map and sequence convergence')
    return names[0], routes


def unwind(path, name, image, frame):
    with path.open('rb') as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name('.symtab')
        sym, = syms.get_symbol_by_name(name)
        index = sym['st_shndx']
        require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0
                and sym['st_size'] == elf.get_section(index)['sh_size'] == SIZE, 'complete source section')
        off, = [r['r_offset'] for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
                if r['r_info_type'] == 2 and r['r_addend'] == 0
                and syms.get_symbol(r['r_info_sym'])['st_shndx'] == index]
        src = frame_bytes(elf.get_section_by_name('.eh_frame').data(), off-8)
    dst = frame_bytes(image.data, frame['fde'])
    require(frame['lsda'] is None and src[12:17] == dst[12:17] == struct.pack('<IB', SIZE, 0)
            and src[17:].rstrip(bytes(1)) == dst[17:].rstrip(bytes(1)), 'CFI program and no LSDA')
    program = src[17:].rstrip(bytes(1))
    print('source FDE header', src[:17].hex(), 'trailing DW_CFA_nop bytes', len(src) - 17 - len(program))
    return dict(source_cfi=program.hex(), target_fde=dst.hex())


def validate_body(source, raw, fields, destinations):
    require(len(source) == len(raw) == SIZE, 'extent')
    require(Counter(d['kind'] for d in fields) == {2: 128, 4: 157}, 'RELA census')
    score = compare(source, raw, fields)
    require(score['relocation_qualified'] and score['non_relocation_bytes'] == 5797, 'stable bytes')
    for d, dst in zip(fields, destinations, strict=True):
        off = d['offset']
        require(d['addend'] == -4 and d['width'] == 4 and source[off:off+4] == bytes(4), 'unplaced RELA')
        require(START + off + 4 + struct.unpack_from('<i', raw, off)[0] == dst, 'redirected operand')
    require(score['raw_equal_bytes'] == 5891, 'raw score')
    return score


def validate_data(image, literals, table, offsets):
    require(len(literals) == 127 and table == TABLE and len(offsets) == len(set(offsets)) == 114,
            'literal and table cardinality')
    for off, text in literals:
        require(lib.refers(image, START, off, ('bytes', text.encode().hex())), 'literal mismatch')
    starts = {i.address-START for i in MD.disasm(image.body(START), START)}
    entries = [table+v-START for v, in struct.iter_unpack('<i', image.at(table, 456))]
    require(entries == offsets and set(offsets) <= starts, 'signed table and instruction boundaries')
    require(image.at(START+0x12, 13) == bytes.fromhex('4883e814b94d000000480f43c8'), 'index and fallback')
    require(START + offsets[77] == 0x46b954c and START + offsets[110] == 0x46b936e, 'DD and qqq')


def bind_helper(functions, owner, name, image, address):
    local = [f for f in functions[name] if f[0] == owner]
    (_, body, refs), = local or functions[name]
    raw = image.body(address)
    row = dict(symbol=lib.short(name), start=address, end=address+len(raw), source_size=len(body),
               source_body_sha256=digest(body), target_body_sha256=digest(raw), sites=[])
    if len(raw) == len(body):
        row['comparison'] = compare(body, raw, [d for d, _ in refs])
    return row


def check_binding(helper, item):
    require((helper['start'], helper['end'], helper['target_body_sha256']) ==
            (item['start'], item['end'], item['target_body_sha256']), 'wrong helper window')


def registered(root, image, helpers):
    """Compare the earlier, disjoint compiler captures, without using them as this probe's output."""
    index = json.loads((root / 'research/byte-windows.json').read_bytes())
    require(set(SHARDS) <= set(index['shards']), 'missing helper shard')
    by_start = {h['start']: h for h in helpers}
    rows = {}
    docs = {}
    for shard in SHARDS:
        for item in json.loads((root / shard).read_bytes())['windows']:
            a = item['start']
            if a not in by_start:
                continue
            require(a not in rows and item['target'] == 'node115', 'nonunique helper registration')
            check_binding(by_start[a], item)
            src = item['source']
            require(src['encoding'] == 'binary', 'helper source')
            with (root / src['path']).open('rb') as f:
                f.seek(src.get('offset', 0))
                body = f.read(src.get('length', item['end']-a))
            require(digest(body) == src['body_sha256'], 'helper capture digest')
            ref = item.get('relocations')
            fields = []
            if ref:
                if ref['path'] not in docs:
                    docs[ref['path']] = json.loads((root / ref['path']).read_bytes())
                fields = docs[ref['path']]
                for key in ref['pointer']:
                    fields = fields[int(key) if isinstance(fields, list) else key]
                if isinstance(fields, dict):
                    fields = [fields]
            metrics = compare(body, image.body(a), fields)
            require(metrics['relocation_qualified'], 'earlier helper no longer qualifies')
            rows[a] = dict(start=a, end=item['end'], id=item['id'], shard=shard, evidence=item['evidence'],
                           component=item['component'], dependency=item.get('dependency'),
                           source_body_sha256=digest(body), source_offset=src.get('offset', 0),
                           target_body_sha256=item['target_body_sha256'], count=len(fields),
                           raw_equal_bytes=metrics['raw_equal_bytes'],
                           non_relocation_bytes=metrics['non_relocation_bytes'])
    require(rows.keys() == by_start.keys() and len(rows) == 76, 'helper coverage')
    items = [rows[a] for a in sorted(rows)]
    require(sum(r['raw_equal_bytes'] == r['end']-r['start'] for r in items) == 5, 'earlier raw matches')
    require(all(x['end'] <= y['start'] for x, y in zip(items, items[1:]))
            and all(h['end'] <= START or h['start'] >= END for h in items), 'overlapping helper FDEs')
    print('Rechecked 76 disjoint earlier windows, 5 raw and 71 qualified after relocation masking')
    return items


def analyze(image, frame, folder):
    functions, shared = source_functions(folder)
    name, routes = source_route(functions)
    (obj, body, refs), = functions[name]
    raw = image.body(START)
    fields, destinations, literals, offsets = [], [], [], []
    helpers = {}
    operands = {}
    for op in MD.disasm(raw, START):
        if op.disp_size == 4 and 'rip' in op.op_str:
            operands[op.address-START+op.disp_offset] = op.mnemonic
        elif op.mnemonic in ('call', 'jmp') and op.imm_size == 4:
            operands[op.address-START+op.imm_offset] = op.mnemonic
    for d, ref in refs:
        off = d['offset']
        dest = image.operand(START, off)
        fields.append(d)
        destinations.append(dest)
        if d['kind'] == 2:
            if ref[0] == 'symbol':
                ref = shared.get(ref[1], ref)
            require(operands[off] == 'lea' and lib.refers(image, START, off, ref) is True, 'PC32 data')
            if ref[0] == 'bytes':
                literals.append([off, bytes.fromhex(ref[1]).decode()])
            else:
                require(ref[0] == 'table' and dest == TABLE and off == 34 and not offsets, 'branch table')
                offsets = ref[1]
        else:
            require(d['kind'] == 4 and ref[0] == 'symbol' and operands[off] in ('call', 'jmp')
                    and body[off-1] in (0xe8, 0xe9), 'PLT32 call or tail')
            symbol = ref[1]
            if symbol not in helpers:
                helpers[symbol] = bind_helper(functions, obj, symbol, image, dest)
            require(helpers[symbol]['start'] == dest, 'inconsistent callee')
            helpers[symbol]['sites'].append(off)
    validate_data(image, literals, TABLE, offsets)
    score = validate_body(body, raw, fields, destinations)
    hs = list(helpers.values())
    require(len({h['start'] for h in hs}) == len(hs) == 76
            and sum(len(h['sites']) for h in hs) == 157, 'helper symbol bindings')
    row = dict(**frame, source_offset=0, symbol=lib.short(name), routes=routes, callers=incoming(image),
               unwind=unwind(obj, name, image, frame), source_body_sha256=digest(body),
               target_body_sha256=digest(raw), relocations=fields, destinations=destinations, helpers=hs,
               literals=literals, table=TABLE, variant_offsets=offsets, **score)
    with (folder / 'x86_64-unknown-linux-gnu/release/shared').open('rb') as f:
        elf = ELFFile(f)
        sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
        sec = elf.get_section(sym['st_shndx'])
        start = sym['st_value'] - sec['sh_addr']
        linked = sec.data()[start:start + sym['st_size']]
        link_score = compare(body, linked, fields)
        require(link_score['relocation_qualified'], 'linker changed code')
        print(folder.name, 'object', digest(body), 'symbol suffix', name.split('17h')[-1])
        print(folder.name, 'linked VA', hex(sym['st_value']), digest(linked),
              link_score['raw_equal_bytes'], 'object/linked bytes equal raw')
    return row, body


def replay(image, frame, row, archived, body):
    raw = image.body(START)
    fields, destinations = row['relocations'], row['destinations']
    require(all(row[k] == v for k, v in frame.items()) and row['end'] == END
            and row['source_offset'] == 0 and row['callers'] == incoming(image), 'FDE and callers')
    require(row['source_body_sha256'] == digest(body) and row['target_body_sha256'] == digest(raw),
            'input body hashes')
    metrics = validate_body(body, raw, fields, destinations)
    require(all(row[k] == v for k, v in metrics.items()), 'comparison replay')
    literals, table, offsets = row['literals'], row['table'], row['variant_offsets']
    validate_data(image, literals, table, offsets)
    cfi = row['unwind']
    target = frame_bytes(image.data, frame['fde'])
    require(target.hex() == cfi['target_fde'] and frame['lsda'] is None
            and target[17:].rstrip(bytes(1)) == bytes.fromhex(cfi['source_cfi']),
            'unwind program')
    by_off = {d['offset']: v for d, v in zip(fields, destinations, strict=True)}
    direct = {d['offset'] for d in fields if d['kind'] == 4}
    require(len(by_off) == 285 and by_off[34] == table
            and set(by_off)-direct == {34} | {off for off, _ in literals}
            and Counter(body[n-1] for n in direct) == {0xe8: 129, 0xe9: 28}, 'operand classification')
    helpers = row['helpers']
    require(len({h['start'] for h in helpers}) == len(helpers) == len(archived) == 76
            and sorted(direct) == sorted(off for h in helpers for off in h['sites']), 'helper census')
    for h, ref in zip(sorted(helpers, key=lambda v: v['start']), archived, strict=True):
        check_binding(h, ref)
        require(all(by_off[off] == h['start'] for off in h['sites'])
                and digest(image.body(h['start'])) == h['target_body_sha256'], 'helper target')
    matches = {h['start'] for h in helpers if h.get('comparison', {}).get('relocation_qualified')}
    require(matches == {0x47330f0, 0x4734750}, 'same-build helper matches')
    for altered in (raw[:-1], raw + bytes(1), bytes([raw[0] ^ 1]) + raw[1:],
                    image.body(0x46bd4e0), image.body(0x28f20d0), image.body(0x53bda70)):
        reject(validate_body, body, altered, fields, destinations)
    for d in fields:
        altered = bytearray(raw)
        altered[d['offset']] ^= 1
        reject(validate_body, body, altered, fields, destinations)
    reject(validate_data, image, [[literals[0][0], '!']] + literals[1:], table, offsets)
    reject(validate_data, image, literals, table, [offsets[1], offsets[0]] + offsets[2:])
    reject(check_binding, helpers[0], next(r for r in archived if r['start'] != helpers[0]['start']))
    print('0x46b9320..0x46bae39', digest(body), '5891/6937 raw, 5797/5797 outside 285 RELAs')
    print('127 literals, 114 offsets, two inbound calls, CFI, 129 calls and 28 tail jumps to 76 FDEs')
    print('Same build qualifies 2/76 helpers. No extra helper credit.')
    print('Rejected truncation, extension, opcode change, three sibling writers, string change,',
          'table swap, wrong helper and all 285 redirected operands')


def candidate(row):
    evidence = str(DOC.relative_to(ROOT))
    window = dict(id='node115-aw-vote-direct-json-46b9320', component='action-wire', target='node115',
                  label='VoteGlobalAction Serialize, direct pretty JSON',
                  start=START, end=END, target_body_sha256=row['target_body_sha256'],
                  source_kind='Rust 1.95.0 ThinLTO action serializer',
                  boundary_basis='Complete #115 FDE, STT_FUNC, CFI, two callers, 114 offsets and 127 literals',
                  evidence=evidence, source=dict(path=str(BIN.relative_to(ROOT)), encoding='binary',
                                                offset=0, length=SIZE, body_sha256=row['source_body_sha256']),
                  relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(schema_version=1, windows=[window])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=2, type=Path)
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--registry', nargs='?', const=ROOT, type=Path, help='root of helper evidence checkout')
    parser.add_argument('--candidate', type=Path)
    args = parser.parse_args()
    require(not args.record or args.builds is not None, 'record requires two builds')
    image = lib.Image(lib.NODE.read_bytes())
    require(digest(image.data) == SHA, 'target')
    print('RE-005 #3912 Linux x86-64 node #115', SHA)
    frame, = [f for f in lib.eh_frame_records(image.data)[1] if f['start'] == START]
    if args.builds:
        a, b = args.builds
        require(not a.samefile(b), 'two build directories required')
        row, body = analyze(image, frame, a)
        require((row, body) == analyze(image, frame, b), 'independent comparisons differ')
        print('Independent object comparisons agree')
        if args.record:
            older = registered(args.registry or ROOT, image, row['helpers'])
            doc = dict(target_sha256=SHA, base=BASE_COMMIT, inputs=inputs(), records=[row],
                       helper_registrations=older, compiler=subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True))
            BIN.write_bytes(body)
            DOC.write_text(json.dumps(doc, separators=(',', ':'), sort_keys=True) + '\n')
    doc = json.loads(DOC.read_bytes())
    require(doc['target_sha256'] == SHA and doc['base'] == BASE_COMMIT, 'target provenance')
    saved, = doc['records']
    if args.builds:
        require(doc['inputs'] == inputs() and row == saved and body == BIN.read_bytes(), 'stale build capture')
    replay(image, frame, saved, doc['helper_registrations'], BIN.read_bytes())
    if args.registry and not args.record:
        require(registered(args.registry, image, saved['helpers']) == doc['helper_registrations'],
                'helper registration drift')
    if args.candidate:
        args.candidate.write_text(json.dumps(candidate(saved), separators=(',', ':'), sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
