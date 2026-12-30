"""RE-009 #3910. Compare the complete count-based checkpoint maintenance routine."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT / 'research/work-items'
sys.path.insert(0, str(PACKETS / 'RE-009-i3910-archive-tx-placement'))
from check import SHA, addresses, one, prior, require, sha, word
from visitor import compare, data, function, read, rows, secs

WINDOW_PREFIX = 'node115-fp-storage-checkpoint-prune-'
START, SIZE = 0x38c51f0, 1268
TEXT = {
    0x7a1462: b'%Y-%m-%dT%H:%M:%S%.3fZ',
    0x435bce: b'*pruning old evm state checkpoints: n_keep=\xc0\x08, first=\xc0\x07, last=\xc0\0',
    0x43460d: b'\xc0\x0a WARN >>> \xc0\x04 @@ \xc0\x02\n\n\0',
    0x4659e8: b'remove_dir',
}
# Compiler roles and observed linked destinations. Keep source bytes unplaced.
ROLES = {
    0x4468e30: '4scan', 0x3d5dab0: 'from_iter_in_place', 0x1629690: 'now',
    0x1689420: 'Display', 0x3915780: 'Debug', 0x41cae90: 'DelayedFormat',
    0x46dd7f0: 'Display', 0x41ca900: 'LimitedDisplay', 0x5c9b830: 'print',
    0x635de30: 'sdallocx', 0x1500a60: 'is_dir', 0x1561530: '5retry',
    0x436cb90: 'insertion_sort_shift_left', 0x5c87d50: 'Once4call',
    0x36f2690: 'driftsort_main', 0x38eb3a0: 'drop_in_place',
    0x38fb3b0: 'drop_in_place', 0x3d61740: 'IntoIter', 0x1680cab: 'panic_in_cleanup',
}


def incoming(md, dyn):
    caller, pc = 0x4d98c40, 0x4d98d59
    frame = one(r['fde'] for r in rows if r['start'] == caller)
    require(frame+8+word(read(frame, 16), 8) == caller and word(read(frame, 16), 12) == 832,
            'dispatcher extent')
    ins = {i.address: i for i in md.disasm(read(caller, 832), caller)}
    require(ins[0x4d98d51].bytes == bytes.fromhex('be64000000'), 'keep 100')
    call = ins[pc]
    slot = pc+call.size+call.disp
    require(call.bytes[:2] == b'\xff\x15' and slot == 0x64e9548 and
            dyn[slot] == ('relative', START), 'dispatcher GOT')
    print('dispatcher', hex(pc), 'via', hex(slot), 'keep 100')
    return dict(caller=hex(caller), pc=hex(pc), slot=hex(slot), raw=read(pc-8, 14).hex())


def control(folder):
    body, refs, frame, lsda = function(folder, 'prune')
    sym, kind, add = refs[0x46b]
    require('driftsort_main' in sym and (kind, add) == (4, -4)
            and body[0x46a] == 232 and len(body) == SIZE-1, 'local sort negative')
    print('local sort', len(body), 'PLT32 +0x46b', sha(body))
    return dict(body=body.hex(), fde=frame.hex(), lsda=lsda.hex(), fields=refs)


def formatting_and_sort(folder, refs, fields, scan, check_cie, dyn):
    """Follow the parent symbols in this build, without registering dependencies twice."""
    results = []
    for off, n, count, pad in [(0x40a, 178, 0, 0), (0x1a0, 341, 9, 0),
                               (0x1eb, 14641, 271, 4), (0x20a, 19, 1, 0), (0x229, 120, 5, 4)]:
        name = refs[off][0].removeprefix('.text.')
        start = fields[off]
        path, _, size = one(x for x in scan['definition'](folder, name) if x[1] == name)
        pos = one(r['fde'] for r in rows if r['start'] == start)
        target_fde = read(pos, 4+word(read(pos, 4), 0))
        require(pos+8+word(target_fde, 8) == start and word(target_fde, 12) == size == n,
                'helper extent')
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            text = '.text.' + name
            raw = elf.get_section_by_name(text).data()
            if count:
                body, edges, frame, lsda = function(folder, name)
                require(raw == body, 'helper object')
            else:
                require(elf.get_section_by_name('.rela'+text) is None and
                        elf.get_section_by_name('.gcc_except_table.'+name) is None, 'sort leaf')
                rs = elf.get_section_by_name('.rela.eh_frame')
                syms = elf.get_section(rs['sh_link'])
                index = elf.get_section_index(text)
                at = one(r['r_offset'] for r in rs.iter_relocations() if
                         syms.get_symbol(r['r_info_sym'])['st_shndx'] == index
                         and (r['r_info_type'], r['r_addend']) == (2, 0))-8
                eh = elf.get_section_by_name('.eh_frame').data()
                frame, edges, lsda = eh[at:at+4+word(eh, at)], {}, b''
        skip = 17+frame[16]
        require(frame[12:17] == target_fde[12:17] and frame[skip:] == target_fde[skip:]+bytes(pad)
                and frame[16] == (4 if off == 0x1eb else 0), 'helper CFI')
        cie = None
        if off == 0x1eb:
            cie = check_cie(path, name, pos, dyn)
            require(len(lsda) == 80 and lsda == read(pos+17+word(target_fde, 17), 80),
                    'formatter exceptions')
        target = read(start, n)
        mask, observed = set(), {}
        for i, (sym, kind, add) in sorted(edges.items()):
            require(kind in (2, 4, 9) and 0 <= i <= n-4 and raw[i:i+4] == bytes(4),
                    'helper RELA')
            mask.update(range(i, i+4))
            dest = start+i+word(target, i)-add
            require(observed.setdefault(sym, dest) == dest, 'helper binding')
            if kind == 9:
                require(dest in dyn, 'helper dynamic slot')
        require(len(raw) == n and len(edges) == count and len(mask) == 4*count and
                all(b == target[i] for i, b in enumerate(raw) if i not in mask), 'helper text')
        equal = sum(x == y for x, y in zip(raw, target))
        print(hex(start), 'size', n, 'raw', equal, 'unmasked', n-len(mask), 'CFI pad', pad)
        results.append(dict(start=hex(start), symbol=name, raw_equal=equal, source=raw.hex(),
                            target_sha256=sha(target), fde=hex(pos), compiler_fde=frame.hex(),
                            extra_cfi_nops=pad, lsda=lsda.hex(), cie=cie, fields=edges))
    return results


def check(folder):
    scan = runpy.run_path(str(PACKETS/'RE-009-i3910-home-scan/census.py'))
    path, name, size = one(x for x in scan['definition'](folder, 'prune') if x[1] == 'prune')
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        section = elf.get_section_by_name('.text.prune')
        sym = one(elf.get_section_by_name('.symtab').get_symbol_by_name(name))
        require(elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64' and
                elf.get_section(sym['st_shndx']).name == section.name and
                section.data_size == size == SIZE, 'object extent')
    dyn, resume = addresses(data, secs)
    pos = one(r['fde'] for r in rows if r['start'] == START)
    refs, target, raw = compare(folder, name, START, SIZE)
    _, _, fde, lsda = function(folder, name)
    check_cie = runpy.run_path(str(PACKETS/'RE-009-i3910-archive-cleanup/census.py'))['check_cie']
    cie = check_cie(path, name, pos, dyn)
    ls = pos+17+word(read(pos, 21), 17)
    require(len(lsda) == 68 and len(fde) == 84, 'unwind extents')
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    parent = incoming(md, dyn)
    ins = list(md.disasm(target, START))
    require(len(ins) == 264 and sum(i.size for i in ins) == SIZE, 'decode')
    require([(i.address, i.op_str) for i in ins if i.mnemonic == 'call' and i.size < 5]
            == [(0x38c54e6, 'r14'), (0x38c551d, 'qword ptr [rcx]'), (0x38c55a7, 'r15')],
            'indirect instructions')
    rip = {i.address-START+i.disp_offset for i in ins if i.disp_size == 4 and '[rip ' in i.op_str}
    direct = {i.address-START+1 for i in ins if i.bytes[0] == 232}
    require(direct == {i for i, r in refs.items() if r[1] == 4} and
            rip == set(refs)-direct and not direct & rip and
            Counter(r[1] for r in refs.values()) == {2: 14, 4: 10, 9: 13}, 'operand sets')
    wins = {w['start']: w for w in prior.load_registry(ROOT)['windows'] if w['target'] == 'node115'}
    for a, w in wins.items():
        if a < START+SIZE and w['end'] > START:
            require(w['id'] == WINDOW_PREFIX+format(START, 'x'), 'overlap')
    bindings, fields, peers, relocs = {}, {}, {}, []
    for off, (symbol, kind, add) in sorted(refs.items()):
        require(add == {0x11d: 20, 0x12c: 4, 0x435: 20}.get(off, -4), 'addend')
        dest = START+off+word(target, off)-add
        require(bindings.setdefault(symbol, dest) == dest, 'inconsistent destination')
        fields[off] = dest
        r = dict(offset=off, width=4, type=kind, addend=add, symbol=symbol, target_va=hex(dest))
        goal = dest
        if kind == 9:
            mode, goal = dyn[dest]
            require(mode == 'relative', 'GOT relocation')
            r['got'] = [mode, hex(goal)]
        if goal in ROLES:
            w = wins[goal]
            require(ROLES[goal] in symbol and sha(read(goal, w['end']-goal)) == w['target_body_sha256'],
                    'peer role or hash')
            peers[hex(goal)] = [w['id'], w['target_body_sha256']]
        elif goal == resume:
            require(symbol == '_Unwind_Resume' and kind == 4, 'resume PLT')
        else:
            require(kind == 2 and goal in (*TEXT, 0x64f0190, 0x63fe250, 0x63fe278), 'data role')
        relocs.append(r)
    require(len(peers) == len(ROLES) and refs[0x46c][1] == 9 and fields[0x46c] == 0x64e9268,
            'code bindings')
    # Compare all four compiler literal payloads, including format bytecode.
    seen = set()
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        rels = elf.get_section_by_name('.rela.text.prune')
        syms = elf.get_section(rels['sh_link'])
        for rel in rels.iter_relocations():
            dest = fields[rel['r_offset']]
            if dest in TEXT:
                symbol = syms.get_symbol(rel['r_info_sym'])
                payload = elf.get_section(symbol['st_shndx']).data()
                offset = symbol['st_value']
                n = len(TEXT[dest])
                require(payload[offset:offset+n] == TEXT[dest] == read(dest, n), 'literal')
                seen.add(dest)
    require(seen == set(TEXT), 'literal set')
    print('format templates', len(seen), 'bytes', sum(map(len, TEXT.values())))
    scan['location'](dyn, fields[0x443], b'std/src/sync/once.rs', 219, 20)
    require([i for i, d in fields.items() if d == 0x64f0190] == [0x11d, 0x12c, 0x419, 0x435]
            and 'CONFIG' in refs[0x419][0] and dyn[0x64f0190] == ('relative', 0x15689d0),
            'lazy initializer')
    table = fields[0x43c]
    require(table == 0x63fe250 and read(table, 24) == struct.pack('<QQQ', 0, 8, 8)
            and [dyn[table+i] for i in (24, 32)] == [('relative', 0x1568980), ('relative', 0x155fd80)],
            'Once table')
    masked = {i+j for i in refs for j in range(4)}
    diff = [i for i, b in enumerate(raw) if target[i] != b]
    require(len(diff) == 138 and set(diff) <= masked, 'raw differences')

    def agrees(buf):
        return (len(buf) == SIZE and all(buf[i] == b for i, b in enumerate(raw) if i not in masked)
                and all(START+i+word(buf, i)-refs[i][2] == d for i, d in fields.items()))

    require(agrees(target) and not agrees(target[:-1]) and not agrees(read(START+1, SIZE)), 'extent')
    bad = bytearray(target)
    for i in range(SIZE):
        bad[i] ^= 1
        require(not agrees(bad), 'undetected mutation')
        bad[i] ^= 1
    print('PASS 1268 byte mutations, entry shift and truncation,', len(peers), 'peer hashes')
    linked_helpers = formatting_and_sort(folder, refs, fields, scan, check_cie, dyn)
    drops = []
    for i, length in [(0x484, 120), (0x4b5, 124), (0x4e2, 143)]:
        sym = refs[i][0].removeprefix('.text.')
        dest = fields[i]
        rels, linked, source = compare(folder, sym, dest, length)
        require(len(rels) == 2 and all(
            spec == ('_rjem_sdallocx', 9, -4) and dest+j+4+word(linked, j) == 0x64df4a0
            for j, spec in rels.items()), 'cleanup slots')
        drops.append(dict(start=hex(dest), body=source.hex(), relocations=rels))
    collector, edges, frame, table_bytes = function(folder, refs[0xb0][0])
    require(len(collector) == 478 and len(table_bytes) == 44, 'collector profile control')
    print('same-build collector 478 vs 486 bytes, LSDA 44 vs 28', sha(collector))
    child = dict(body=collector.hex(), fields=edges, fde=frame.hex(), lsda=table_bytes.hex())
    return raw, dict(rechecked=drops, linked_helpers=linked_helpers, collector_mismatch=child,
                     start=START, end=START+SIZE, target_sha256=sha(target), source_offset=0,
                     source_body_sha256=sha(raw), symbol=name, incoming=parent, peers=peers,
                     fde=hex(pos), compiler_fde=fde.hex(), cie=cie, compiler_lsda=lsda.hex(),
                     lsda_va=hex(ls), differences=diff, unmasked=SIZE-len(masked),
                     raw_equal=SIZE-len(diff), relocations=relocs)


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+'/bodies.bin', prefix+'/census.json'
    windows = []
    for k, r in enumerate(records):
        start = r['start']
        label = 'Count-based checkpoint pruning'
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='storage', target='node115',
            start=start, end=r['end'], label=label, target_body_sha256=r['target_sha256'],
            evidence=c, source_kind='first-party clean-room rebuild',
            boundary_basis='ELF FDE, Rust STT_FUNC, dispatcher GOT xref, CFI and LSDA',
            source=dict(path=b, encoding='binary', offset=r['source_offset'],
                        length=r['end']-start, body_sha256=r['source_body_sha256']),
            relocations=dict(path=c, pointer=['records', k, 'relocations'])))
    return dict(windows=windows, evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/fp-storage.json"
    old = index.read_bytes()
    require(shard.relative_to(ROOT).as_posix() in json.loads(old)["shards"], "storage shard")
    register(HERE)
    doc, storage = json.loads(index.read_bytes()), json.loads(shard.read_bytes())
    new = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    require(len(new) == 1, "registered rows")
    storage["windows"].extend(new)
    doc["windows"] = [w for w in doc["windows"] if w not in new]
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n", encoding="utf-8")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n", encoding="utf-8")


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('tree', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    negative = control(args.tree/'local')
    blob, record = check(args.tree/'split')
    report = dict(target_sha256=SHA, records=[record], local_sort=negative)
    for name, content in [('bodies.bin', blob), ('census.json', (json.dumps(report, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
    if args.register:
        register_storage()
