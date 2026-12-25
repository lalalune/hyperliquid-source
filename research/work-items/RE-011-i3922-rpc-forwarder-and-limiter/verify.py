"""RE-011 #3922. Compare untouched relocatable Rust functions with node #115.

extract builds one capture from two compiler outputs. check repeats the node
side of the comparison using the saved compiler evidence with no build.
"""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHARD = ROOT / 'research/byte-windows/evm-rpc-forwarder-and-limiter.json'
sys.path.insert(0, str(HERE.parent / 'RE-012-i3911-lock-drop'))
from compare_drop import Image, elf, require, sha

PROFILE, PARSE, OWN, RAW = 0x16eeaa0, 0x1700bd0, 0x17023b0, 0x173ea10
FORWARD, LIMITER = 0x17480e0, 0x175ceb0
FREE, MALLOC, RESUME, PANIC = 0x635de30, 0x6355830, 0x63f0a50, 0x1680cab
VALUE, DROP, ALLOC_ERROR = 0x17044a0, 0x16e7320, 0x141e264
TEMPLATE, ONE, CLOSURE, EMPTY, JUMP = 0x438af2, 0x4592b0, 0x640b5d0, 0x640b600, 0x47e0ec
LABELS = {
    PROFILE: 'ProfiledMutex::new for the EVM expensive-call limiter, 136-byte permit pool model',
    PARSE: 'serde_json::from_str::<JsonRpcResponse> in the raw transaction forwarder',
    OWN: 'jsonrpsee_types::ErrorObject::owned::<Value, String> in the raw transaction forwarder',
    RAW: 'serde_json::value::to_raw_value::<Value> for forwarded RPC error data',
}
DEPS = {PARSE: 'serde_json', OWN: 'jsonrpsee-types', RAW: 'serde_json'}
# Actual target FDE extents, required symbol substrings, parent FDE and call instruction.
TARGETS = {
    PROFILE: (941, ('ProfiledMutex$LT$T$GT$3new',), LIMITER, 0x175d1a1),
    PARSE: (445, ('serde_json2de8from_str', 'JsonRpcResponse'), FORWARD, 0x174ab57),
    OWN: (295, ('jsonrpsee_types5error', 'ErrorObject5owned', 'value5Value', 'string6String'),
          FORWARD, 0x174af02),
    RAW: (269, ('serde_json3raw12to_raw_value', 'value5Value'), OWN, 0x17023e6),
}
PROBES = {'limiter': ('profile', 'direct', 868, [PROFILE]),
          'codecs': ('response', 'fewer', 440, [PARSE, OWN, RAW])}
EDGES = {
    PROFILE: ['memcpy', 0x1508b00, 'memcpy', MALLOC, 'memcpy', 0x154c700, 0x16e4b80,
              TEMPLATE, 0x141e3a0, ONE, 0x1548bb0, 'memcpy', MALLOC, 'memcpy', EMPTY, EMPTY+16,
              CLOSURE, FREE, 0x141e251, ALLOC_ERROR, DROP, PANIC, FREE, 0x16e6f60, FREE,
              0x15516f0, DROP, FREE, RESUME, PANIC],
    PARSE: [0x1707010, FREE, 0x16ffc80, FREE, VALUE, 0x17048c0, PANIC, FREE, RESUME],
    OWN: [RAW, 0x1703f30, VALUE, JUMP, VALUE, FREE, RESUME, PANIC],
    RAW: [MALLOC, 0x173edc0, 0x635a7a0, ALLOC_ERROR, FREE, ALLOC_ERROR, FREE, RESUME],
}
ROLES = {
    0x1508b00: ('node115_site_name',), 0x154c700: ('lock_id6LockId3new',),
    0x16e4b80: ('6String', 'Display3fmt'), 0x141e3a0: ('format_inner',),
    0x1548bb0: ('node115_observer_create',), 0x141e251: ('handle_alloc_error',),
    DROP: ('drop_in_place', 'permit_pools..PermitPools', 'TrackedFile', 'Semaphore'),
    0x16e6f60: ('drop_in_place', 'observer_layout..Observer'), 0x15516f0: ('LockId', '4drop'),
    0x1707010: ('deserialize_map', 'JsonRpcResponse', 'Visitor'), 0x16ffc80: ('peek_error',),
    VALUE: ('drop_in_place', 'serde_json5value5Value'), 0x17048c0: ('drop_in_place', 'JsonRpcError'),
    RAW: TARGETS[RAW][1], 0x1703f30: ('drop_in_place', '6Result', '3Box', 'RawValue', '5Error'),
    0x173edc0: ('serde_json5value3ser', '5Value', 'Serialize9serialize', '3vec3Vech'),
    MALLOC: ('_rjem_malloc',), FREE: ('_rjem_sdallocx',), 0x635a7a0: ('_rjem_realloc',),
    PANIC: ('panic_in_cleanup',), ALLOC_ERROR: ('raw_vec12handle_error',), 'memcpy': ('memcpy',),
}


def extent(im, pc):
    """Read the actual FDE, including for the large, multi-byte LSDA callers."""
    head = im.section('.eh_frame_hdr')
    require(head[:4] == bytes.fromhex('011b033b'), 'frame table encoding')
    base = im.sec['.eh_frame_hdr']['addr']
    lo, hi = 0, struct.unpack_from('<I', head, 8)[0]
    while lo < hi:
        mid = (lo + hi) // 2
        v, = struct.unpack_from('<i', head, 12 + mid*8)
        if base + v < pc:
            lo = mid + 1
        else:
            hi = mid
    entry, delta = struct.unpack_from('<ii', head, 12 + lo*8)
    require(base + entry == pc, 'missing FDE')
    eh, addr = im.section('.eh_frame'), im.sec['.eh_frame']['addr']
    pos = base + delta - addr
    cie_delta, = struct.unpack_from('<I', eh, pos + 4)
    cie = elf.lsda.parse_cie(eh, pos + 12 - cie_delta, addr)
    fde, _ = elf.lsda.parse_fde(eh, pos + 8, cie, addr)
    require(fde['entry'] == pc, 'FDE address')
    return fde['range']


def caller(native, va):
    _, _, parent, pc = TARGETS[va]
    length = extent(native, parent)
    require(length == {LIMITER: 926, FORWARD: 15486, OWN: 295}[parent], 'parent FDE length')
    call = native.read(pc, 5)
    require(parent <= pc <= parent + length - 5 and call[0] == 0xe8 and
            pc + 5 + struct.unpack_from('<i', call, 1)[0] == va, 'direct call')
    result = dict(parent=parent, parent_size=length, call=pc, instruction=call.hex())
    if va == PROFILE:
        lea = native.read(0x175d192, 7)
        loc = 0x175d199 + struct.unpack_from('<i', lea, 3)[0]
        size, line, col = struct.unpack('<QII', native.read(loc + 8, 16))
        path = native.read(native.slots[loc], size).decode()
        require(lea[:3] == bytes.fromhex('488d15') and loc == 0x640f7b8 and
                (path, line, col) == ('evm_rpc/src/expensive_call_limiter.rs', 53, 23), 'track_caller')
        result.update(location=loc, path=path, line=line, column=col)
    return result


def special(im, pc, ref, dest, native):
    """Follow data, closure, and PLT references separately from the code comparison."""
    if ref == RESUME:
        j = im.read(dest, 6)
        require(j[:2] == b'\xff\x25' and
                im.slots[dest + 6 + struct.unpack_from('<i', j, 2)[0]] == '_Unwind_Resume', 'PLT')
        return '_Unwind_Resume'
    if ref == JUMP:
        offsets = [dest + x - pc for x in struct.unpack('<4i', im.read(dest, 16))]
        require(offsets == [122, 177, 163, 170], 'ErrorCode jump table')
        for delta, tag in zip(offsets, (6, 5, 3, 2), strict=True):
            require(im.read(pc + delta, 5) == b'\xb8' + struct.pack('<I', tag), 'error code tag')
        return offsets
    if ref == CLOSURE:
        slots = [im.slots.get(dest + 8*i, n) for i, n in enumerate(struct.unpack('<6Q', im.read(dest, 48)))]
        require(slots[1:3] == [24, 8] and slots[4] == slots[5], 'closure layout')
        if native:
            require(slots == [0x16e66c0, 24, 8, 0x16e5e20, 0x16eee50, 0x16eee50], 'closure entries')
        else:
            require('drop_in_place' in im.names[slots[0]] and 'vtable.shim' in im.names[slots[3]]
                    and 'closure' in im.names[slots[4]], 'closure symbols')
        return slots
    if ref == EMPTY:
        require(im.read(dest, 32) == bytes(32) and im.read(im.slots[dest], 16) == b'\xff'*16
                and all(dest + i not in im.slots for i in (8, 16, 24)), 'empty hash table')
        return im.slots[dest]
    if ref == EMPTY + 16:
        return im.read(dest, 16).hex()
    value = {TEMPLATE: b'\x0fprofiled_mutex/\xc0\x0c/acquire_all\0', ONE: struct.pack('<d', 1.0)}[ref]
    require(im.read(dest, len(value)) == value, 'literal')
    return value.hex()


def obj_function(directory, name, size):
    from elftools.elf.elffile import ELFFile

    found = []
    for path in sorted((directory / 'objects').glob('*.rcgu.o')):
        with path.open('rb') as fd:
            obj = ELFFile(fd)
            require(obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64', 'compiler ELF')
            syms = obj.get_section_by_name('.symtab')
            for sym in syms.iter_symbols():
                if sym.name != name or sym['st_info']['type'] != 'STT_FUNC':
                    continue
                idx = sym['st_shndx']
                sec = obj.get_section(idx)
                require(sym['st_size'] == size == sec['sh_size'] and sym['st_value'] == 0
                        and sec.name.startswith('.text.') and sec['sh_flags'] & 4, 'whole function')
                rela = obj.get_section_by_name('.rela' + sec.name)
                require(rela['sh_info'] == idx and rela['sh_type'] == 'SHT_RELA', 'object RELA section')
                rels, symbols = [], []
                for r in rela.iter_relocations():
                    s = syms.get_symbol(r['r_info_sym'])
                    symbols.append(s.name or obj.get_section(s['st_shndx']).name)
                    rels.append(dict(offset=r['r_offset'], kind=r['r_info_type'], addend=r['r_addend']))
                found.append((sec.data(), rels, symbols, dict(file=path.name, sha256=sha(path.read_bytes()),
                                                              section=sec.name)))
    require(len(found) == 1, ('compiler function not unique', name, len(found)))
    return found[0]


def select(link, start):
    parts = TARGETS[start][1]
    (name, _, _, va, size), = [s for s in link.syms if s[1] == 2 and s[4] and
                              'closure' not in s[0] and all(t in s[0] for t in parts)]
    return name, va, size


def capture_function(link, directory, start):
    name, pc, size = select(link, start)
    require(size == TARGETS[start][0], 'linked STT_FUNC size')
    code, rels, symbols, obj = obj_function(directory, name, size)
    linked = link.read(pc, size)
    lr = [dict(offset=a-pc, kind=info & 0xffffffff, addend=add)
          for a, info, add in struct.iter_unpack('<QQq', link.section('.rela.text')) if pc <= a < pc + size]
    lr.sort(key=lambda r: r['offset'])
    edges = []
    for ref, r, sym, post in zip(EDGES[start], rels, symbols, lr, strict=True):
        require((r['offset'], r['kind']) == (post['offset'], post['kind']), 'link vs object fields')
        slot, dest = link.edge(pc, r)
        symbol = link.names.get(dest, '') if isinstance(dest, int) else dest
        edge = dict(object_reference=sym, linked_addend=post['addend'], source_operand=slot,
                    source=dest, source_symbol=symbol)
        if ref in ROLES:
            require(all(t in symbol for t in ROLES[ref]), (hex(start), ref, symbol))
            if ref != 'memcpy':
                edge['source_size'] = next(s[4] for s in link.syms if s[0] == symbol and s[3] == dest)
        else:
            edge['source_data'] = special(link, pc, ref, dest, False)
        edges.append(edge)
    return dict(start=start, symbol=name, source_va=pc, object=obj, source_hex=code.hex(),
                linked_hex=linked.hex(), source_fde=link.frame(pc), relocations=rels, bindings=edges)


def capture(probe, directory):
    pos, neg, control_size, addresses = PROBES[probe]
    link, other = Image(directory / pos), Image(directory / neg)
    name, pc, n = select(other, addresses[0])
    require(n == control_size != TARGETS[addresses[0]][0], 'negative control')
    records = [capture_function(link, directory, a) for a in addresses]
    return dict(probe=probe, link_sha256=sha(link.blob), control_sha256=sha(other.blob),
                control=dict(symbol=name, size=n, sha256=sha(other.read(pc, n))), functions=records)


def evaluate(native, f):
    start, pc = f['start'], f['source_va']
    n, parts, _, _ = TARGETS[start]
    src, linked = bytes.fromhex(f['source_hex']), bytes.fromhex(f['linked_hex'])
    require(all(t in f['symbol'] for t in parts), 'source symbol')
    nf, sf = native.frame(start), f['source_fde']
    require(nf['range'] == sf['range'] == len(src) == len(linked) == n and sf['entry'] == pc,
            'whole FDE and source extent')
    require(nf['sites'] == sf['sites'], 'LSDA call sites')
    require(bytes.fromhex(nf['cfi']).rstrip(b'\0') == bytes.fromhex(sf['cfi']).rstrip(b'\0'), 'CFI')
    target = native.read(start, n)
    rels = f['relocations']
    score = elf.bp.compare(src, target, rels)
    require(score['relocation_qualified'] and elf.bp.compare(src, linked, rels)['relocation_qualified'],
            'non-relocation bytes')
    known, bindings = {}, []
    for ref, r, b in zip(EDGES[start], rels, f['bindings'], strict=True):
        off = r['offset']
        kind = 2 if ref in (TEMPLATE, ONE, CLOSURE, EMPTY, EMPTY+16, JUMP, 0x16e4b80) else (
            4 if ref in (DROP, 0x16e6f60, RESUME, 0x1707010, 0x16ffc80, VALUE, 0x17048c0,
                         RAW, 0x1703f30, 0x173edc0) else 9)
        require(src[off:off+4] == bytes(4) and r['kind'] == kind and
                r['addend'] == (12 if ref == EMPTY+16 else -4), 'unplaced RELA field')
        slot, dest = native.edge(start, r)
        require(dest == ref, 'target destination')
        require(pc + off + 4 + struct.unpack_from('<i', linked, off)[0] == b['source_operand'],
                'linked operand')
        require(r['kind'] == 9 or b['source_operand'] == b['source'], 'direct reference')
        require(known.setdefault(ref, b['source']) == b['source'], 'repeated destination')
        row = dict(**b, target_operand=slot, target=dest)
        if ref in ROLES:
            require(all(t in b['source_symbol'] for t in ROLES[ref]) and
                    b['object_reference'].removeprefix('.text.') == b['source_symbol'], 'linked symbol')
        else:
            row['target_data'] = special(native, start, ref, dest, True)
            if ref not in (CLOSURE, EMPTY):
                require(row['target_data'] == row['source_data'], 'constant or jump table')
            elif ref == CLOSURE:
                vt = row['source_data']
                require(vt[1:3] == [24, 8] and vt[4] == vt[5], 'closure layout')
        bindings.append(row)
    require(len(known) == len(set(known.values())), 'distinct destinations within one function')
    if start == PROFILE:
        require(known[EMPTY+16] == known[EMPTY]+16, 'adjacent empty table halves')
    return dict(start=start, end=start+n, caller=caller(native, start), target_body_sha256=sha(target),
                source_body_sha256=sha(src), target_fde=nf, bindings=bindings, comparison=score)


def evaluate_all(native, captures):
    records, windows = [], []
    source = bytearray()
    folder = HERE.relative_to(ROOT).as_posix()
    evidence = folder + '/records.json'
    for key, data in zip(PROBES, captures, strict=True):
        _, _, control_size, addresses = PROBES[key]
        require(data['probe'] == key and data['control']['size'] == control_size, 'control record')
        for va, f in zip(addresses, data['functions'], strict=True):
            require(f['start'] == va, 'function selection')
            result = evaluate(native, f)
            size = TARGETS[va][0]
            index = len(records)
            row = dict(id=f'node115-i3922-rpc-{va:x}', label=LABELS[va] + f' ({va:#x})',
                       component='evm-rpc', target='node115', start=va, end=va+size,
                       target_body_sha256=result['target_body_sha256'],
                       source=dict(path=folder+'/objects.bin', encoding='binary', offset=len(source),
                                   length=size, body_sha256=result['source_body_sha256']),
                       evidence=evidence, source_kind='first-party clean-room rebuild',
                       boundary_basis='Complete node #115 .text FDE and unplaced STT_FUNC, CFI and LSDA checked',
                       relocations=dict(path=evidence, pointer=['records', index, 'relocations']))
            if va in DEPS:
                row.update(dependency='vendored-crates', dependency_identity='vendored-crates:'+DEPS[va],
                           source_kind='published-crate rebuild')
            # The profile constructor and raw-value callee have earlier registrations.
            if va not in (PROFILE, RAW):
                windows.append(row)
            records.append(dict(**result, relocations=f['relocations'], source_offset=len(source)))
            source.extend(bytes.fromhex(f['source_hex']))
    require(records[2]['bindings'][0]['source'] == captures[1]['functions'][2]['source_va'],
            'ErrorObject must call the same to_raw_value')
    return {HERE / 'records.json': encode(dict(target_sha256=elf.SHA256, records=records)),
            HERE / 'objects.bin': bytes(source), SHARD: encode(dict(schema_version=1, windows=windows))}


def encode(value):
    return (json.dumps(value, separators=(',', ':'), sort_keys=True) + '\n').encode()


def controls(native, captures):
    def reject(name, f):
        try:
            evaluate(native, f)
        except ValueError:
            return
        raise ValueError('accepted corruption ' + name)

    def flip(f, part, offset):
        code = bytearray.fromhex(f[part])
        code[offset] ^= 1
        f[part] = code.hex()

    for original in (f for c in captures for f in c['functions']):
        f = deepcopy(original)
        flip(f, 'source_hex', 0)
        reject('opcode', f)
        f = deepcopy(original)
        f['source_hex'] = f['source_hex'][:-2]
        reject('short body', f)
        f = deepcopy(original)
        f['relocations'].pop()
        reject('missing relocation', f)
        f = deepcopy(original)
        flip(f, 'linked_hex', f['relocations'][0]['offset'])
        reject('redirected displacement', f)
        f = deepcopy(original)
        f['source_fde']['sites']['call_sites'][0]['byte_length'] += 1
        reject('landing range', f)
        f = deepcopy(original)
        f['source_fde']['cfi'] = 'ff'
        reject('CFI', f)
    f = deepcopy(captures[1]['functions'][1])
    f['bindings'][EDGES[OWN].index(JUMP)]['source_data'][1] += 1
    reject('jump table', f)
    f = deepcopy(captures[0]['functions'][0])
    f['bindings'][EDGES[PROFILE].index(CLOSURE)]['source_data'][1] += 8
    reject('closure size', f)
    print('rejected 26 corruptions across four FDEs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--extract', choices=PROBES)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('builds', nargs='*', type=Path)
    args = parser.parse_args()
    native = Image(elf.NODE, True)
    if args.extract:
        a, b = args.builds
        require(a.resolve() != b.resolve(), 'distinct build directories')
        first = capture(args.extract, a)
        require(encode(first) == encode(capture(args.extract, b)), 'independent compiles')
        for f in first['functions']:
            row = evaluate(native, f)
            print(hex(row['start']), row['comparison']['bytes'], 'bytes,',
                  len(f['relocations']), 'fields, CFI and LSDA equal, zero non-relocation differences')
        print(args.extract, 'two identical captures', first['link_sha256'], 'control', first['control']['size'])
        outputs = {HERE / (args.extract + '.json'): encode(first)}
    else:
        require(not args.builds, 'specify --extract for build comparisons')
        captures = [elf.bp.loads_evidence((HERE / (k + '.json')).read_text()) for k in PROBES]
        outputs = evaluate_all(native, captures)
        if args.self_test:
            controls(native, captures)
    for path, value in outputs.items():
        if args.write:
            path.write_bytes(value)
        else:
            require(value == path.read_bytes(), 'changed evidence ' + path.name)
        print(path.name, len(value), sha(value))
    print('PASS node115', elf.SHA256)


if __name__ == '__main__':
    main()
