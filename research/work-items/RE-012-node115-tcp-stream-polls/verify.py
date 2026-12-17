"""Static RE-012 replay. Run from the checkout with the Cargo target dir as argument."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, summarize
from elf_index import sections


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


# (FDE, Cargo binary, defining object, symbol fragment). Cross-check with
# incoming edges below. The two Arc instantiations use distinct allocation sizes.
BODIES = [
    (0x5ab3a50, 'exact', 'exact', '10read_exact28'),
    (0x2b780d0, 'header', 'header', 'tcp_polls_1155drive'),
    (0x2b698f0, 'timed', 'timed', 'tcp_polls_1155drive'),
    (0x4784d00, 'context', 'context', 'Stream$LT$S$GT$3new'),
    (0x4784e20, 'context', 'net_utils', '6Stream9peer_addr'),
    (0x47812c0, 'context', 'net_utils', 'Traffic20megabytes_per_second'),
    (0x477d440, 'context', 'net_utils', 'SpecFromIterNested'),
    (0x26a05f0, 'timed', 'timed', 'thread_local6native5eager7destroy'),
    (0x4783b10, 'context', 'context', 'drop_in_place$LT$tokio..net..tcp..stream..TcpStream'),
    (0x4783b60, 'context', 'context', 'drop_in_place$LT$net_utils..tcp..asynchronous..Compression'),
    (0x4783d80, 'context', 'context', 'drop_in_place$LT$net_utils..tcp..asynchronous..Traffic'),
    (0x5cff6a0, 'context', 'net_utils', '16Arc$LT$T$C$A$GT$9drop_slow'),
    (0x476bb00, 'context', 'net_utils', '16Arc$LT$T$C$A$GT$9drop_slow'),
    (0x2a026d0, 'header', 'header', '6anyhow5error72'),
    (0x4ece740, 'exact', 'exact', '6anyhow5error72'),
    (0x4775ea0, 'context', 'net_utils', '6anyhow5error72'),
    (0x2a02200, 'header', 'header', '6anyhow5error31'),
    (0x4ece680, 'exact', 'exact', '6anyhow5error31'),
    (0x4775bf0, 'context', 'net_utils', '6anyhow5error31'),
]
NEGATIVES = [
    (0x4781450, 'context', 'context', 'Traffic3get'),
    (0x4785a10, 'context', 'context', 'Compression3get'),
    (0x5cdfa50, 'exact', 'tokio', 'PollEvented$LT$E$GT$9poll_read'),
    (0x5ce94c0, 'timed', 'tokio', 'timeout10poll_delay'),
    (0x4781080, 'context', 'context', 'tokio..io..poll_evented..PollEvented$LT$E$GT$$u20$as'),
    (0x4783c50, 'context', 'context', 'drop_in_place$LT$tokio..runtime..io..registration..Registration'),
]
CALLS = {
    0x5ab3a50: [0x5ab4746, 0x5ab4a42, 0x5ab53f8],
    0x2b780d0: [0x2b78c42, 0x2b78ec4, 0x2cb0959],
    0x2b698f0: [0x2b7971a, 0x2cafc09],
    0x477d440: [0x4781cae],
    0x47812c0: [0x477d4ba, 0x477d622],
    0x4784d00: [0x2b7877d, 0x2afb7c7, 0x2cc0cbb, 0x5a60328, 0x5ab41c4],
    0x4784e20: [0x5a66010, 0x5a69734],
    'getpeername': [0x5c8b7ee],
    0x477f8c0: [0x2b79ace],
    0x47855c0: [0x2b79c3b, 0x5ab5f70],
    0x5cdfc90: [0x5ab67ec],
    0x5ab5be0: [0x5ab6d5e],
    0x4ece740: [0x5ab6854],
    0x476f130: [0x47814b4],
    0x476f010: [0x4785a77],
    0x15d6730: [0x4780a1b, 0x4783434],
    0x477d970: [0x47852f9],
    0x4782260: [0x477d990],
    0x476f4a0: [0x4785346],
    0x476f710: [0x47853bd],
    0x4768f00: [0x4781deb],
    0x476c990: [0x4781dfa],
    0x476f920: [0x4781d12],
    0x1562120: [0x47855f7],
}
CONSTANTS = {0x4559c0: 16, 0x451210: 8, 0x450170: 16, 0x458d50: 8, 0x4599a0: 8, 0x94d48e: 9, 0x451540: 16}
LOCATIONS = {0x644af18, 0x644af30, 0x644f388, 0x64bad88, 0x64bb068, 0x64c5840}
# Resolve each conversion to its own method table. The first two builds
# outline cleanup differently, so retain those four negative comparisons.
TABLES = {
    0x6444c48: ('header', 'header', [0x2a01b00, 0x2a01800, 0x2a01bd0, 0x2a01c40, 0x2a01e50, 0x2a01bb0]),
    0x649e4d8: ('exact', 'exact', [0x4ecdcc0, 0x4ecdca0, 0x4ecdf30, 0x4ecdfc0, 0x4ece0b0, 0x4ecdee0]),
    0x6496b68: ('context', 'net_utils', [0x477aa10, 0x4775a10, 0x4775a60, 0x4775a80, 0x477ab20, 0x4775a30]),
}
METHODS = ('11object_drop', '10object_ref', '12object_boxed', '15object_downcast',
           '17object_drop_front', '12no_backtrace')
for root, crate_name, targets in TABLES.values():
    for index, address in enumerate(targets):
        destination = NEGATIVES if index in [0, 4] and root != 'context' else BODIES
        destination.append((address, root, crate_name, 'anyhow5error' + METHODS[index]))
TRAITS = {0x64445c0, 0x6444890, 0x649e030, 0x649e300, 0x6496828, 0x6496a08}

# Retain instruction ranges for the framing decisions outside the compared FDEs.
SITES = [
    (0x2b78941, 0x2b7894b), (0x2b78970, 0x2b7897a), (0x2b7903f, 0x2b79049),
    (0x2b791c6, 0x2b791ce), (0x2b799f6, 0x2b79a01), (0x2b79a72, 0x2b79a7c),
    (0x2b79abd, 0x2b79ace), (0x2b79c2f, 0x2b79c3b), (0x2b7a193, 0x2b7a19d),
    (0x2afb7ae, 0x2afb7c7), (0x2b7876c, 0x2b7877d), (0x5ab4a42, 0x5ab4a67),
    (0x5ab6d0e, 0x5ab6d38), (0x5ab5e77, 0x5ab5e7b), (0x5ab5f63, 0x5ab5f70),
    (0x5ab603b, 0x5ab605d), (0x5ab6792, 0x5ab679b), (0x5ab6a6c, 0x5ab6a7a),
    (0x4785251, 0x478526c), (0x47852ce, 0x47852f9), (0x4785310, 0x478531d),
    (0x478534b, 0x47853bd), (0x478540b, 0x4785413), (0x4782300, 0x4782362),
    (0x4782385, 0x47823e2), (0x477dacc, 0x477db4f), (0x4781cb7, 0x4781ce9),
    (0x4781ddb, 0x4781e00), (0x4768fd8, 0x4768ff9), (0x1562273, 0x1562296),
    (0x47855d8, 0x47855f2), (0x4781491, 0x47814b4), (0x4785a54, 0x4785a77),
]


# Keep initial record ordinals stable for existing catalogue pointers.
REPORT = [
    (0x4780920, 'report', 'net_utils', 'lock_api..mutex..Mutex$LT$R$C$T$GT$$u20$as$u20$core..default..Default'),
    (0x47834c0, 'report', 'net_utils', 'lock_api..mutex..Mutex$LT$R$C$T$GT$$u20$as$u20$core..default..Default'),
]
REPORT_NEGATIVES = [
    (0x477d970, 'report', 'net_utils', 'SpecFromIterNested'),
    (0x4768f00, 'report', 'net_utils', 'insertion_sort_shift_left'),
]


def reporter_data(image):
    relative = image.relative()
    require(struct.unpack('<d', image.read(0x458f40, 8))[0] == 300, 'LZ4 sampling')
    require(image.read(0x4559c0, 16) == struct.pack('<QQ', 1 << 63, 1 << 63), 'sort key mask')
    results = []
    for slot, start, name_at, metric, task, vt, drop, poll, map_slot, default in [
        (0x64fdc60, 0x4780990, 0x7e1be8, 'tcp_traffic', 'traffic_logger',
         0x6497428, 0x4780b20, 0x4781880, 0x64fdc20, 0x4780920),
        (0x64fdcb0, 0x47833c0, 0x7e1c86, 'tcp_lz4_stats', 'lz4_stats',
         0x6497698, 0x4783670, 0x4784e90, 0x64fdcc0, 0x47834c0),
    ]:
        require(relative[slot] == start and relative[map_slot] == default, 'lazy function pointer')
        require(image.read(name_at, len(metric+task)) == (metric+task).encode(), 'task strings')
        require(struct.unpack('<QQ', image.read(vt+8, 16)) == (0x150, 8), 'future layout')
        require(relative[vt] == drop and relative[vt+24] == poll, 'future vtable')
        _, end = image.exact_fde(start)
        results.append(dict(slot=slot, initializer=start, code=image.read(start, end-start).hex(),
                            name_at=name_at, metric=metric, task=task, vtable=vt,
                            drop=image.exact_fde(drop), poll=image.exact_fde(poll),
                            map_slot=map_slot, default=default))
    return results


def cstring(strings, start):
    return strings[start:strings.index(0, start)].decode()


def stable(name):
    # Rust disambiguators and private LLVM suffixes are not linkage proof.
    name = re.sub(r'^\.text\.(unlikely\.)?', '', name)
    name = name.removeprefix('.data.rel.ro..L')
    name = re.sub(r'17h[0-9a-f]{16}E$', '', name.split('.llvm.')[0])
    name = re.sub(r'Cs[0-9A-Za-z]+_', 'Cs_', name)
    name = re.sub(r'anon\.[0-9a-f]{32}\.\d+', 'anon', name)
    return re.sub(r'\.LCPI\d+_\d+', '.LCPI', name)


class Object:
    def __init__(self, path):
        blob = path.read_bytes()
        ss = sections(blob)
        self.data = {s['name']: blob[s['offset']:s['offset'] + s['size']] for s in ss}
        self.symbols = []
        for idx, info, _, section, value, size in struct.iter_unpack('<IBBHQQ', self.data['.symtab']):
            sec = ss[section]['name'] if section < len(ss) else ''
            name = cstring(self.data['.strtab'], idx) or sec
            self.symbols.append((name, sec, value, size, info & 15))

    def rela(self, sec):
        for at, info, addend in struct.iter_unpack('<QQq', self.data.get('.rela' + sec, b'')):
            yield at, info & 0xffffffff, addend, self.symbols[info >> 32]


def objects(directory, binary, crate):
    release = directory / 'release'
    deps = release / 'deps'
    root, = (p.name for p in deps.glob(binary + '-????????????????')
             if p.samefile(release / binary))
    prefix = root + '.' + crate + ('.' if crate == binary else '-')
    return [Object(p) for p in sorted(deps.glob(prefix + '*.o'))]


def select(group, fragment, start):
    matches = []
    for obj in group:
        for name, sec, value, size, kind in obj.symbols:
            if kind != 2 or fragment not in name or not sec.startswith('.text.'):
                continue
            code = obj.data[sec]
            require(value == 0 and len(code) == size, 'expected complete STT_FUNC ' + name)
            if start == 0x477d970 and any('megabytes_per_second' in r[3][0] for r in obj.rela(sec)):
                continue
            allocation = {0x5cff6a0: 24, 0x476bb00: 40}.get(start)
            if allocation and b'\xbe' + struct.pack('<I', allocation) not in code:
                continue
            matches.append((obj, name, sec, code))
    require(len(matches) == 1, f'{fragment} selected {len(matches)} symbols')
    return matches[0]


def signed(data, at):
    return struct.unpack_from('<i', data, at)[0]


def displacement(base, body, at):
    return base + at + 4 + signed(body, at)


def edge(image, slot):
    return image.relative().get(slot, image.imports.get(slot, slot))


def callers(image):
    out = []
    for dest, sites in CALLS.items():
        for pc in sites:
            insn = image.read(pc, 6)
            if insn[0] == 0xe8:
                insn = insn[:5]
                operand = displacement(pc, insn, 1)
            else:
                require(insn[:2] == b'\xff\x15', f'call at {pc:#x}')
                operand = displacement(pc, insn, 2)
            require(edge(image, operand) == dest, f'wrong destination at {pc:#x}')
            out.append(dict(pc=pc, fde=image.fde(pc), instruction=insn.hex(), operand=operand, target=dest))
    return out


def jump_offsets(obj, table, base, section):
    rel = {i: (k, a, sym) for i, k, a, sym in obj.rela(table)}
    offsets = []
    for delta in range(0, 16, 4):
        k, a, (_, dest, v, _, _) = rel[base + delta]
        require(k == 2 and dest == section, 'unexpected object switch relocation')
        offsets.append(v + a - delta)
    return offsets


def check_switch(data, address, start, expected):
    offsets = [address + signed(data, i) - start for i in range(0, 16, 4)]
    require(offsets == expected, 'switch target mismatch')


def bind(image, start, body, obj, section, relocation, tokio):
    at, kind, addend, (name, sec, value, _, _) = relocation
    record = dict(offset=at, object_symbol=stable(name))
    if kind == 22:
        record['tls_offset'] = signed(body, at)
        return record
    dest = displacement(start, body, at)
    record['operand'] = dest
    if sec.startswith('.rodata._ZN'):
        offsets = jump_offsets(obj, sec, value + addend + 4, section)
        data = image.read(dest, 16)
        check_switch(data, dest, start, offsets)
        require(all(0 <= d < len(body) for d in offsets), 'out-of-body switch target')
        record.update(switch_bytes=data.hex(), offsets=offsets)
    elif dest in {0x6497408, 0x6497418, 0x6497620, 0x6497630}:
        base = 0x6497408 if start == 0x4780920 else 0x6497620
        require(dest == base + addend + 4, 'empty map operand')
        require(obj.data[sec] == image.read(base, 32) == bytes(32), 'empty map template')
        (off, k, a, (_, empty, v, _, _)), = obj.rela(sec)
        require((off, k) == (0, 1), 'empty map pointer')
        group = obj.data[empty][v+a:v+a+16]
        require(group == image.read(image.relative()[base], 16) == b'\xff' * 16, 'empty group')
        record.update(map_template=base, empty_group=image.relative()[base])
    elif dest in CONSTANTS:
        if not sec:
            (obj, sec, value), = ((other, s, v) for other in tokio
                                  for n, s, v, _, _ in other.symbols if n == name and s)
        pos = value + addend + 4
        literal = obj.data[sec][pos:pos + CONSTANTS[dest]]
        require(literal == image.read(dest, CONSTANTS[dest]), f'constant differs {dest:x} {name} {sec} {literal.hex()}')
        record['constant_hex'] = literal.hex()
    elif dest in LOCATIONS:
        path, line, col = image.location(dest, image.relative())
        record['target_location'] = ['/'.join(path.split('/')[-3:]), line, col]
    elif dest in TRAITS:
        data = obj.data[sec]
        require(len(data) == 88 and data == image.read(dest, 88), 'trait data differs before fixups')
        entries = list(obj.rela(sec))
        require([r[0] for r in entries] == [0, *range(24, 88, 8)], 'unexpected trait layout')
        record['trait_data_hex'] = data.hex()
        record['trait_bindings'] = []
        for off, k, a, (method, _, _, _, _) in entries:
            require((k, a) == (1, 0), 'unexpected trait entry')
            target = image.relative()[dest + off]
            record['trait_bindings'].append(dict(offset=off, symbol=stable(method), target=target))
    elif dest in TABLES:
        rows = list(obj.rela(sec))
        require(len(obj.data[sec]) == 48 and len(rows) == 6, 'expected six error methods')
        record['vtable'] = []
        for i, (off, k, a, (method, _, _, _, _)) in enumerate(rows):
            require((off, k, a) == (8*i, 1, 0), 'unexpected method entry')
            target = image.relative()[dest + off]
            require(target == TABLES[dest][2][i] and METHODS[i] in method, 'wrong method slot')
            record['vtable'].append(dict(method=stable(method), target_fde=image.exact_fde(target)))
    else:
        target = edge(image, dest)
        if kind == 9:
            require(target != dest, 'unresolved GOT entry')
        if isinstance(target, str):
            require(target == name, 'import name mismatch')
        elif name != '_Unwind_Resume':
            record['target_extent'] = image.exact_fde(target)
        record['target'] = target
    return record


def controls(image, source, body, rows):
    # At 0x5ab3a80, change LOCK. At 0x5ab3ac4, change the poll_read call.
    bad = bytearray(body)
    require(bad[0x30] == 0xf0, 'missing lock')
    bad[0x30] ^= 1
    require(not compare(source, bad, rows)['relocation_qualified'], 'lock mutation passed')
    bad = bytearray(body)
    bad[0x75] ^= 1
    require(compare(source, bad, rows)['relocation_qualified'], 'expected masked displacement')
    require(displacement(0x5ab3a50, bad, 0x75) != 0x5cdfa50, 'wrong call passed')
    table = bytearray(image.read(0x939fd8, 16))
    table[12] ^= 1
    try:
        check_switch(table, 0x939fd8, 0x5ab3a50, [34, 256, 243, 77])
    except ValueError:
        return
    raise ValueError('wrong resume target passed')


def port_table(code, table):
    # 0x478576f lea eax,[r15-4002], test eax,0xfffd, sete cl, [rax+rcx*8].
    require(code[:3] == bytes.fromhex('418d87') and code[7:10] == bytes.fromhex('31c9a9')
            and code[14:20] == bytes.fromhex('0f94c1488d05')
            and code[24:] == bytes.fromhex('f30f7e04c8'), 'port selection instructions')
    delta = signed(code, 3)
    mask = struct.unpack_from('<I', code, 10)[0]
    values = struct.unpack('<dd', table)
    actual = [values[int(((port + delta) & mask) == 0)] for port in range(1 << 16)]
    require(all(v == (0.05 if i in (4002, 4004) else 0.001)
                for i, v in enumerate(actual)), 'port selection differs')
    return dict(delta=delta, mask=mask, seconds_candidates=values, ports_checked=len(actual),
                second_entry_ports=[i for i, v in enumerate(actual) if v == values[1]])


def timing(image):
    selector = image.read(0x478576f, 29)
    table_va = displacement(0x478576f, selector, 20)
    require(table_va == 0x452ea0, 'timing parameter table')
    table = image.read(table_va, 16)
    policy = port_table(selector, table)
    for offset in (3, 10):
        corrupt = bytearray(selector)
        corrupt[offset] ^= 1
        try:
            port_table(corrupt, table)
        except ValueError:
            continue
        raise ValueError('mutant port selector accepted')
    import_slots = {
        0x47855f7: 0x1562120, 0x47857a6: 0x1548bb0, 0x47858c4: 0x1547530,
        0x5ab5d26: 0x477e950, 0x5ab5e3f: 0x477f040, 0x2b79ace: 0x477f8c0,
        0x5ab5f70: 0x47855c0, 0x2b79c3b: 0x47855c0,
    }
    calls = []
    for pc, target in import_slots.items():
        insn = image.read(pc, 6)
        slot = displacement(pc, insn, 2)
        require(insn[:2] == b'\xff\x15' and image.relative()[slot] == target, 'timing call')
        calls.append(dict(pc=pc, slot=slot, destination=image.exact_fde(target)))
    for pc in [0x5ab5c4a, 0x5ab5ebe, 0x2b79ab2, 0x2b79b99, 0x5ab5f02, 0x2b79bd2]:
        insn = image.read(pc, 5)
        target = 0x5c84210 if pc in [0x5ab5f02, 0x2b79bd2] else 0x5c842e0
        require(insn[0] == 0xe8 and displacement(pc, insn, 1) == target, 'timing clock')
        calls.append(dict(pc=pc, destination=image.exact_fde(target)))
    require(image.read(0x47855f2, 5) == bytes.fromhex('bf32000000'), 'divisor')
    require(image.read(0x1562290, 6) == bytes.fromhex('4885d20f94c0'), 'remainder test')
    require(image.read(0x4785625, 9) == bytes.fromhex('410fb66e1a450fb77e'), 'direction and port')
    require(image.read(0x47857c2, 8) == struct.pack('<d', 0.5), 'record field')
    require(image.read(0x458d50, 8) == struct.pack('<d', 1e9), 'nanos per second')
    require(image.read(0x7e1c9c, 5) == b'inout', 'timing directions')
    require(image.read(0x44f828, 14) == b'\x08tcp_lz4/\xc0\x01_\xc0\x00', 'timing label')
    spans = [(0x5ab5eb9, 0x5ab5f76), (0x2b79b99, 0x2b79c41), (0x47855cf, 0x4785641),
             (0x1562273, 0x1562296), (0x47856a9, 0x47856c5), (0x4785701, 0x47857d2),
             (0x4785837, 0x47858ca), (0x1548bc1, 0x1548bd2), (0x1548dcc, 0x1548e19),
             (0x1547541, 0x1547559), (0x15475b1, 0x1547601), (0x15478c3, 0x15478e8)]
    return dict(target_sha256=SHA256, calls=calls, table=table.hex(), selector=policy,
                operands=[dict(start=a, end=b, fde=image.fde(a), data=image.read(a, b-a).hex())
                          for a, b in spans])


def replay(directory):
    image = load_image()
    image.read = lambda va, n: image.blob[image.offset(va):image.offset(va) + n]
    symbols = image.named['.dynsym']['offset']
    strings = image.named['.dynstr']['offset']
    image.imports = {p: cstring(image.blob, strings + struct.unpack_from('<I', image.blob, symbols + i*24)[0])
                     for p, k, _, i in image.relocations() if k == 6}
    results = dict(target_sha256=SHA256, calls=callers(image), reporters=reporter_data(image), records=[])
    results['sites'] = [dict(start=a, end=b, fde=image.fde(a), data=image.read(a, b-a).hex())
                        for a, b in SITES]
    require(struct.unpack('<d', image.read(0x459b70, 8))[0] == 20, 'send deadline')
    require(struct.unpack('<d', image.read(0x458cd8, 8))[0] == 30, 'traffic sampling')
    for pc, seconds in [(0x2b78970, 40), (0x2b79a72, 20), (0x2b7a193, 60)]:
        require(struct.unpack('<d', image.read(pc + 2, 8))[0] == seconds, 'timeout immediate')
    for pc in [0x2b799fd, 0x5ab6059]:
        require(struct.unpack('<I', image.read(pc, 4))[0] == 4_000_000, 'chunk size')
    cache, chunks, offset = {}, [], 0
    for start, binary, crate, fragment in BODIES + NEGATIVES + REPORT + REPORT_NEGATIVES:
        if (binary, crate) not in cache:
            cache[binary, crate] = objects(directory, binary, crate)
        obj, name, section, source = select(cache[binary, crate], fragment, start)
        _, end = image.exact_fde(start)
        body = image.read(start, end - start)
        row = dict(start=start, end=end, target_body_sha256=sha(body), binary=binary, crate=crate,
                   symbol=stable(name), source_offset=offset, source_size=len(source),
                   source_body_sha256=sha(source))
        if len(source) == len(body):
            if binary in ('header', 'exact', 'timed') and (binary, 'tokio') not in cache:
                cache[binary, 'tokio'] = objects(directory, binary, 'tokio')
            rel = list(obj.rela(section))
            rows = [dict(offset=o, kind=k, addend=a, **({'relaxation': 'gottpoff-ie-le'} if k == 22 else {}))
                    for o, k, a, _ in rel]
            metrics = compare(source, body, rows)
            require(metrics['relocation_qualified'], f'{start:#x} unmatched')
            row.update(relocations=rows, comparison=metrics,
                       bindings=[bind(image, start, body, obj, section, r, cache.get((binary, 'tokio'), ())) for r in rel])
            if start == 0x5ab3a50:
                controls(image, source, body, rows)
        else:
            require((start, binary, crate, fragment) in NEGATIVES + REPORT_NEGATIVES, f'{start:#x} unexpected length')
            row['comparison'] = None
        chunks.append(source.hex() + '\n')
        offset += len(source)
        results['records'].append(row)
    results['summary'] = summarize([r['comparison'] for r in results['records'] if r['comparison']])
    return results, ''.join(chunks), timing(image)


def expected_build(traffic_order=False):
    # A different codegen partition changed three already-unmatched bodies.
    # Construct the second complete expectation from those exact bytes, keeping
    # all comparison metrics, bindings and the original build intact.
    records = json.loads((HERE / 'records.json').read_text())
    changes = json.loads((HERE / 'registry-build.json').read_text())
    require(changes['target'] == SHA256, 'registry target')
    replacements = changes['changes']
    require(set(replacements) == {'0x4781450', '0x4785a10', '0x4781080'}, 'negative set')
    raw = (HERE / 'rebuilt.hex').read_text().splitlines()
    chunks, offset = [], 0
    for row, data in zip(records['records'], raw, strict=True):
        item = replacements.get(hex(row['start']))
        if item:
            data = item['source']
            require(row['comparison'] is None and len(bytes.fromhex(data)) == item['length']
                    and sha(bytes.fromhex(data)) == item['sha256'], 'registry build pin')
            row.update(source_size=item['length'], source_body_sha256=item['sha256'])
        if traffic_order and row['start'] == 0x4768f00:
            # The reporter's insertion sort now qualifies. Verify it against
            # the complete body and literal from the separate reporter build.
            packet = HERE.parent / 'RE-012-node115-traffic-sort'
            order = json.loads((packet/'records.json').read_text())
            item, = (r for r in order['records'] if r['start'] == row['start'])
            require(order['target_sha256'] == SHA256 and
                    item['target_body_sha256'] == row['target_body_sha256'], 'sort target')
            pos, size = item['source_offset'], item['source_size']
            data = bytes.fromhex((packet/'rebuilt.hex').read_text())[pos:pos+size].hex()
            require(sha(bytes.fromhex(data)) == item['source_body_sha256'], 'sort source')
            del row['comparison']
            for field in ('source_size', 'source_body_sha256', 'relocations', 'comparison'):
                row[field] = item[field]
            row['bindings'] = [dict(offset=45, object_symbol='.LCPI', operand=0x4559c0,
                                    constant_hex=struct.pack('<QQ', 1 << 63, 1 << 63).hex())]
        row['source_offset'] = offset
        offset += row['source_size']
        chunks.append(data)
    if traffic_order:
        records['summary'] = summarize([r['comparison'] for r in records['records'] if r['comparison']])
    return json.dumps(records, indent=2)+'\n', '\n'.join(chunks)+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target_dir', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result, rebuilt, samples = replay(args.target_dir)
    if args.write:
        (HERE / 'records.json').write_text(json.dumps(result, indent=2)+'\n')
        (HERE / 'rebuilt.hex').write_text(rebuilt)
        (HERE / 'timing.json').write_text(json.dumps(samples, indent=2)+'\n')
    else:
        original = ((HERE / 'records.json').read_text(), (HERE / 'rebuilt.hex').read_text())
        actual = (json.dumps(result, indent=2)+'\n', rebuilt)
        label = 'original'
        if actual != original:
            ordered = next(r for r in result['records'] if r['start'] == 0x4768f00)['comparison'] is not None
            require(actual == expected_build(ordered), 'records or rebuilt bodies differ')
            label = 'traffic order' if ordered else 'registry keys'
        require(json.dumps(samples, indent=2)+'\n' == (HERE / 'timing.json').read_text(), 'timing differs')
        print('Pinned stream build:', label)
    print('Port sweep and two selector mutation controls passed', samples['selector'])
    print(SHA256, result['summary'], len(result['records']) - result['summary']['windows'], 'extent mismatches')
    print('Call, LOCK and jump table mutation controls passed')
