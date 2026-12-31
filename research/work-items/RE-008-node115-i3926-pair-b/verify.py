"""RE-008 #3926. Replay two adjacent #115 mempool unwind records from rustc objects."""
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, 'tools')
import unwind_compare_115 as uc
from byte_progress import digest, require

OUT = Path(sys.argv[1])
NODE = Path(uc.TARGET)
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PRUNE, ADMIT, PERSONALITY = 0x2e210f0, 0x2e215f0, 0x5cad7b0
CIE, SLOT = 0x103d604, 0x64efa28
node = NODE.read_bytes()
require(digest(node) == SHA, 'node digest')
sections = {s['name']: s for s in uc.sections(node)}
header = sections['.eh_frame_hdr']['address']


def read(section, va, n):
    s = sections[section]
    pos = va - s['address']
    require(0 <= pos <= pos+n <= s['size'], section)
    off = s['offset'] + pos
    return node[off:off+n]


def section(name):
    s = sections[name]
    return read(name, s['address'], s['size'])


hdr = section('.eh_frame_hdr')
fmt, ptr, count = struct.unpack_from('<4siI', hdr)
require(fmt == bytes.fromhex('011b033b') and header+4+ptr == sections['.eh_frame']['address']
        and len(hdr) == 12+count*8, 'header encodings')
rela = section('.rela.dyn')


def target(pc):
    # Resolve only the requested header entry. Check the FDE itself independently.
    [(i, header_fde)] = [(i, header+y) for i, (x, y) in
                         enumerate(struct.iter_unpack('<ii', hdr[12:])) if header+x == pc]
    size, back, delta, length = struct.unpack('<IIiI', read('.eh_frame', header_fde, 16))
    require(pc == header_fde+8+delta and length > 0, 'PC range')
    fde = read('.eh_frame', header_fde, 4+size)
    return header+12+8*i, header_fde, header_fde+4-back, fde, pc+length


def window(shard, pc):
    path = Path(f'research/byte-windows/{shard}.json')
    [row] = [r for r in json.loads(path.read_bytes())['windows'] if r['start'] == pc]
    src = row['source']
    n, off = src['length'], src['offset']
    code = read('.text', pc, n)
    original = Path(src['path']).read_bytes()[off:off+n]
    require(row['target'] == 'node115' and row['end'] == pc+n == target(pc)[4]
            and digest(code) == row['target_body_sha256'] and len(original) == n
            and digest(original) == src['body_sha256'], 'registry bounds or digest')
    return row, code, original


def disassemble(pc, end):
    text = subprocess.check_output(['objdump', '-dw', '-Mintel', f'--start-address={pc}',
                                    f'--stop-address={end}', str(NODE)], text=True)
    result = {}
    for line in text.splitlines():
        parts = line.split('\t')
        if len(parts) == 3 and parts[0].endswith(':'):
            addr = int(parts[0][:-1], 16)
            result[addr] = (bytes.fromhex(parts[1]), parts[2].split('<')[0].strip())
    require(b''.join(b for b, _ in result.values()) == read('.text', pc, end-pc), 'decode span')
    return result


def xrefs():
    hits = []
    for caller, dest, calls in [
        (0x2e157c0, PRUNE, [0x2e18ce0, 0x2e18e69]), (0x2e1da10, PRUNE, [0x2e1f0ff]),
        (0x2e1f9b0, PRUNE, [0x2e1fdca]), (0x2e098e0, ADMIT, [0x2e0d7c1]),
        (0x2e1a120, ADMIT, [0x2e1aaac])]:
        _, f, _, _, end = target(caller)
        ins = disassemble(caller, end)
        for site in calls:
            raw, _ = ins[site]
            require(raw == b'\xe8'+struct.pack('<i', dest-site-5), 'incoming call')
            hits.append([hex(caller), hex(end), hex(f), hex(site), raw.hex(), hex(dest)])
    return hits


def find_object(folder, symbol):
    found = []
    for path in folder.glob('*.o'):
        obj = uc.Object(path.read_bytes())
        for names, sec, at, size in obj.functions():
            if symbol in names:
                require(at == 0 and size == len(obj.section(sec)), 'complete STT_FUNC')
                found.append((path.name, obj, sec))
    [hit] = found
    return hit


def text_check(obj, sec, pc, code, original, record):
    raw = obj.section(sec)
    rels = obj.relocations(sec)
    require(original == raw and len(rels) == len(record['relocations']), 'registered body')
    linked = bytearray(raw)
    fields = []
    for row in record['relocations']:
        at = row['offset']
        kind, sym, add = rels[at]
        name, typ, index, _, _ = obj.syms[sym]
        label = obj.section_name(index) if typ == 3 else obj.text(name)
        require((kind, label, add) == (row['type'], row['symbol'], row['addend'])
                and kind in (4, 9) and add == -4 and row['width'] == 4, 'text RELA')
        end = int(row['endpoint'], 16)
        struct.pack_into('<i', linked, at, end+add-pc-at)
        fields.append([at, kind, label, add, hex(end)])
    require(linked == code, 'placed code')
    return dict(raw_equal=sum(a == b for a, b in zip(raw, code)), placed_equal=len(code),
                source_sha256=digest(raw), target_sha256=digest(code), rela=fields)


def frame_input(obj, sec):
    info = obj.frame(sec, 0)
    eh, start, end, (cie, parsed), base = obj._sites[sec, 0]
    data, rels = obj.section(eh), obj.relocations(eh)
    fde = data[start:end]
    require(end == len(data) and parsed['augmentation'] == 'zPLR'
            and info['range'] == len(obj.section(sec)), 'final FDE')
    fields = {k: v for k, v in rels.items() if base <= k < base+len(cie) or start <= k < end}
    require(set(fields) == {base+19, start+8, start+17} and all(
        k == 2 and a == 0 and data[p:p+4] == bytes(4) for p, (k, _, a) in fields.items()),
        'expected three zero-addend PC32 fields')
    ref, pos = obj.place(rels[base+19])
    [(off, (kind, sym, add))] = obj.relocations(ref).items()
    require((pos, obj.symbol(rels[base+19][1]), obj.section(ref)) ==
            (0, 'DW.ref.rust_eh_personality', bytes(8)) and
            (off, kind, obj.symbol(sym), add) == (0, 1, 'rust_eh_personality', 0), 'DW.ref')
    require(obj.place(rels[start+8]) == (sec, 0), 'FDE to function')
    table, pos = obj.place(rels[start+17])
    lsda = obj.section(table)
    require(pos == 0 and obj.section_name(table) == '.gcc_except_table.'+obj.section_name(sec)[6:]
            and not obj.relocations(table) and lsda == info['lsda']+bytes(3)
            and info['filters'] == {1: (-1,)} and not info['types'], 'exception section')
    details = dict(cie_offset=base, fde_offsets=[start, end], eh_frame_align=obj.sh[eh][8],
                   nops=len(info['cfa'])-uc.program_end(info['cfa']),
                   rela_pc32=[[k, obj.symbol(sym), a] for k, (_, sym, a) in sorted(fields.items())],
                   dw_ref_rela64=[off, obj.symbol(sym), add], decoded_lsda_bytes=len(info['lsda']),
                   sites=info['sites'], filters=info['filters'])
    return cie, fde, lsda, details


def calls(pc, end, sites):
    ins = disassemble(pc, end)
    out = []
    for addr, (raw, asm) in ins.items():
        if not asm.startswith('call'):
            continue
        # The personality looks up the byte preceding the return PC.
        ip = addr+len(raw)-1-pc
        [(a, n, pad, action)] = [s for s in sites if s[0] <= ip < s[0]+s[1]]
        require(a+n <= end-pc and (not pad or pc+pad in ins), 'call-site range')
        out.append([hex(addr), raw.hex(), asm, hex(pc+pad) if pad else None, action])
    require(len(sites) == len({(a, n) for a, n, _, _ in sites}) and
            all(pc+a in ins and (pc+a+n in ins or pc+a+n == end) for a, n, _, _ in sites),
            'LSDA boundaries')
    return out


def place(cie, fde, pc, f, table):
    # Resolve PC32 RELA and the linker's CIE back-reference. Preserve the length and all nops.
    c, b = bytearray(cie), bytearray(fde)
    struct.pack_into('<i', c, 19, SLOT-(CIE+19))
    struct.pack_into('<Ii', b, 4, f+4-CIE, pc-(f+8))
    struct.pack_into('<i', b, 17, table-(f+17))
    return bytes(c), bytes(b)


def controls(obj, sec, pc, f, table, actual):
    """Change ET_REL inputs upstream of parsing, including a relocation with no code change."""
    eh, pos, end, (_, _), base = obj._sites[sec, 0]
    ls, _ = obj.place(obj.relocations(eh)[pos+17])
    ref, _ = obj.place(obj.relocations(eh)[base+19])
    rela_off = obj.rela[eh][4] + 24*list(obj.relocations(eh)).index(pos+17)
    cie = read('.eh_frame', CIE, 32)
    lsda = read('.gcc_except_table', table, len(obj.section(ls)))
    rejected = {}
    for name, off in [('LSDA_PC32_addend', rela_off+16), ('DW_ref_kind', obj.rela[ref][4]+8),
                      ('CIE_CFA', obj.sh[eh][4]+base+27), ('final_nop', obj.sh[eh][4]+end-1),
                      ('landing_pad', obj.sh[ls][4]+(15 if pc == PRUNE else 7)),
                      ('LSDA_padding', obj.sh[ls][4]+len(lsda)-1)]:
        changed = bytearray(obj.data)
        changed[off] ^= 1
        try:
            c, b, l, _ = frame_input(uc.Object(bytes(changed)), sec)
            require((place(c, b, pc, f, table), l) == ((cie, actual), lsda), 'placed bytes')
        except ValueError as exc:
            rejected[name] = [hex(off), str(exc)]
        else:
            raise ValueError('accepted object mutation '+name)
    return rejected


def compile_record(pc, units, f, table):
    row, code, original = window('fp-consensus', pc)
    evidence = json.loads(Path(row['evidence']).read_bytes())
    record = evidence['records'][0]
    require(row['component'] == 'consensus' and evidence['target_sha256'] == SHA
            and record['start'] == pc and record['end'] == row['end'], 'consensus record')
    path, obj, sec = find_object(OUT if units == 1 else OUT/str(units), record['symbol'])
    text = text_check(obj, sec, pc, code, original, record)
    cie, fde, lsda, detail = frame_input(obj, sec)
    linked_cie, linked_fde = place(cie, fde, pc, f, table)
    h, fp, cp, actual, end = target(pc)
    lp = f+17+struct.unpack_from('<i', actual, 17)[0]
    require((fp, cp, lp) == (f, CIE, table) and actual[16] == 4 and
            record['fde'] == dict(start=pc, end=end, fde=f, cie=CIE, lsda=table), 'target FDE')
    record_out = dict(units=units, registry=row['id'], symbol=record['symbol'], object=path,
                      object_sha256=digest(obj.data), text=text, start=hex(pc), end=hex(end),
                      header_va=hex(h), fde_va=hex(f), table_va=hex(table),
                      input_cie=cie.hex(), input_fde=fde.hex(), input_lsda=lsda.hex(),
                      placed_fde=linked_fde.hex(), **detail)
    if units != 16:
        record_out['rejected_object_mutations'] = controls(obj, sec, pc, f, table, actual)
    return record_out, linked_cie, linked_fde, lsda, actual, h


def verify():
    std, code, rebuilt = window('dep-rust-std', PERSONALITY)
    require(code == rebuilt and 'rust_eh_personality' in std['label'], 'personality window')
    panic, body, linked = window('dep-rust-core-01', 0x1680cab)
    [panic_rela] = [rela[i:i+24] for i in range(0, len(rela), 24)
                    if struct.unpack_from('<Q', rela, i)[0] == 0x64df4c0]
    require(body == linked and 'panic_in_cleanup' in panic['label'] and
            panic_rela == struct.pack('<QQq', 0x64df4c0, 8, panic['start']), 'cleanup slot')
    [relpos] = [24*i for i, (slot, _, _) in enumerate(struct.iter_unpack('<QQq', rela)) if slot == SLOT]
    parsed = uc.parse_cie(read('.eh_frame', CIE, 32), 0, 8, 32, CIE, 0)
    require(parsed['personality_slot'] == SLOT, 'personality slot')
    f, table = 0x11b2548, 0x288880
    old, old_c, old_f, old_l, actual, _ = compile_record(PRUNE, 16, f, table)
    records, spans = [], {}
    for pc, units in [(PRUNE, 12), (ADMIT, 1)]:
        row, c, b, l, original, h = compile_record(pc, units, f, table)
        require(c == old_c and len(b) == 84 and row['nops'] == 2, 'CIE and frame size')
        if pc == PRUNE:
            require(old['text'] == row['text'] and old_l == l and old['nops'] == 6 and
                    old_f != actual and len(old_f) == 88 and old_f[4:] == b[4:]+bytes(4)
                    and old_f[0] != b[0] and old_f[1:4] == b[1:4], '16-CGU negative control')
        row['calls'] = calls(pc, int(row['end'], 16), row['sites'])
        guards = [pad for _, _, _, pad, action in row['calls'] if action == 1]
        [handler] = set(guards)
        pad_va = int(handler, 16)
        require(len(guards) == (1 if pc == PRUNE else 2) and
                read('.text', pad_va, 6) == b'\xff\x15'+struct.pack('<i', 0x64df4c0-pad_va-6)
                and row['text']['rela'][-1][2] in panic['label'], 'cleanup landing pad')
        records.append(row)
        spans['header '+hex(pc)] = (h, struct.pack('<ii', pc-header, f-header), read('.eh_frame_hdr', h, 8))
        spans['FDE '+hex(pc)] = (f, b, original)
        spans['LSDA '+hex(pc)] = (table, l, read('.gcc_except_table', table, len(l)))
        f += len(b)
        table += len(l)
    _, next_f, _, next_raw, _ = target(0x2e22210)
    require(f == next_f and table == f+17+struct.unpack_from('<i', next_raw, 17)[0],
            'next frame and table')
    spans['CIE'] = (CIE, old_c, read('.eh_frame', CIE, 32))
    spans['DW.ref'] = (SLOT, bytes(8), read('.data', SLOT, 8))
    spans['RELATIVE'] = (sections['.rela.dyn']['address']+relpos,
                         struct.pack('<QQq', SLOT, 8, PERSONALITY), rela[relpos:relpos+24])
    raw = {name: dict(va=hex(at), placed=b.hex(), target=t.hex()) for name, (at, b, t) in spans.items()}
    for name, (_, b, t) in spans.items():
        require(b == t, name)
        for i in range(len(b)):
            damaged = bytearray(b)
            damaged[i] ^= 1
            require(damaged != t, name+' mutation accepted')
    return dict(target=SHA, compiler=(OUT/'compiler').read_text().splitlines(),
                personality=[std['id'], hex(PERSONALITY), len(code), digest(code)],
                panic_in_cleanup=[panic['id'], hex(panic['start']), body.hex(), panic_rela.hex()],
                xrefs=xrefs(), prior_padded=old, matches=records, metadata=raw,
                metrics=dict(exact_fdes=len(records), fde_bytes=sum(len(bytes.fromhex(r['placed_fde'])) for r in records),
                             shared_cie_bytes=len(old_c), exception_bytes=table-0x288880,
                             header_bytes=8*len(records), slot_bytes=len(spans['DW.ref'][1]), rela_bytes=24,
                             object_rejections=sum(len(r['rejected_object_mutations']) for r in records),
                             bit_zero_rejections=sum(len(t) for _, _, t in spans.values())))


print(json.dumps(verify(), indent=2, sort_keys=True))
