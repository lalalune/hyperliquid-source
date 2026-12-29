"""RE-012. Bind the TCP registry lookup, growth and first-use paths to node #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-tcp-stream-polls'))
from verify import (SHA256, Object, compare, cstring, displacement, load_image, reporter_data,
                    require, select, sha, stable, summarize)


# The four once guards are fed by distinct two-method trait tables.
TABLES = {
    0x6497340: (0x47808f0, 0x4780400), 0x6497368: (0x4780840, 0x47803a0),
    0x6497518: (0x4783390, 0x4783080), 0x64974d8: (0x47831e0, 0x4783020),
}
SLOTS = {
    0x64fdc60: ('12TRAFFIC_TASK', 16, 0x4780990), 0x64fdc20: ('7TRAFFIC', 64, 0x4780920),
    0x64fdcb0: ('8LZ4_TASK', 16, 0x47833c0), 0x64fdcc0: ('3LZ4', 64, 0x47834c0),
}
GOT = {
    0x64df480: ('_rjem_malloc', 0x6355830), 0x64df490: ('handle_alloc_error', 0x141e251),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30), 0x64df4c0: ('panic_in_cleanup', 0x1680cab),
    0x64df6b8: ('panic_fmt', 0x1680e80), 0x64df830: ('unwrap_failed', 0x1680c10),
    0x64df9f0: ('Once4call', 0x5c87d50), 0x64dffd0: ('panic_poisoned', 0x5c9d1a0),
    0x64e01f8: ('RawMutex9lock_slow', 0x5bb59d0), 0x64e0f38: ('RawMutex11unlock_slow', 0x5bb5650),
    0x64eb128: ('9drop_slow', 0x5cff6a0), 0x64e6ed0: ('9drop_slow', 0x476bb00),
    0x64eb130: ('14reserve_rehash', 0x4763c20), 0x64eb148: ('14reserve_rehash', 0x47654a0),
}
DIRECT = {
    0x47634e0: 'FnOnce9call_once', 0x4763580: 'FnOnce9call_once',
    0x4763690: 'rehash_in_place', 0x4763750: 'prepare_resize', 0x4767140: 'Hasher5write',
    0x47675c0: 'BuildHasher8hash_one', 0x476f130: '11rustc_entry', 0x476f010: '11rustc_entry',
    0x5c842e0: 'Timespec3now',
}
CONSTANTS = {0x4522f0: 16, 0x4511c0: 16, 0x454f80: 16, 0x450790: 16, 0x49bd80: 28}
LOCATIONS = {0x641cc98, 0x6497328, 0x6497390, 0x6497500, 0x6497590}


class Units:
    def __init__(self, directory, binary):
        deps = directory / 'release/deps'
        root, = (p.name for p in deps.glob(binary.replace('-', '_') + '-????????????????')
                 if p.samefile(deps.parent / binary))
        self.group, self.all = [], {}
        self.binary = binary
        for path in sorted(deps.glob(root + '.*.o')):
            obj = Object(path)
            if path.name.startswith(root + ('.net_utils-' if binary == 'tcp-reports' else '.getters.')):
                self.group.append(obj)
            for n, s, v, z, kind in obj.symbols:
                if s and n:
                    self.all.setdefault(n, []).append((obj, s, v, z, kind))

    def data(self, obj, symbol):
        n, sec, v, _, _ = symbol
        if not sec:
            (obj, sec, v, _, _), = self.all[n]
        return obj, sec, v

    def func(self, obj, symbol):
        n, sec, *_ = symbol
        if sec:
            (n,) = (m for m, s, v, z, kind in obj.symbols
                    if s == sec and kind == 2 and v == 0 and z == len(obj.data[s]))
        else:
            (obj, sec, v, z, kind), = self.all[n]
            require(kind == 2 and v == 0 and z == len(obj.data[sec]), 'incomplete function')
        return obj, n, sec, obj.data[sec]

    def child(self, parent, offset, fragment):
        obj, name, sec, _ = parent
        (_, k, a, symbol), = (r for r in obj.rela(sec) if r[0] == offset)
        require(k in (2, 4, 9) and a == -4 and fragment in symbol[0], f'{name} to {fragment}')
        return self.func(obj, symbol)


def image():
    im = load_image()
    im.read = lambda va, n: im.blob[im.offset(va):im.offset(va)+n]
    strings, symbols = (im.named[name]['offset'] for name in ('.dynstr', '.dynsym'))
    im.imports = {p: cstring(im.blob, strings + struct.unpack_from('<I', im.blob, symbols+i*24)[0])
                  for p, k, _, i in im.relocations() if k in (6, 7)}
    plt = im.named['.rela.plt']
    for at in range(plt['offset'], plt['offset']+plt['size'], 24):
        slot, info, _ = struct.unpack_from('<QQq', im.blob, at)
        if info & 0xffffffff == 7:
            i = info >> 32
            im.imports[slot] = cstring(im.blob, strings+struct.unpack_from('<I', im.blob, symbols+i*24)[0])
    return im


def edges(im):
    out = []
    for dest, calls in {
        0x4781450: [0x4784d1c, 0x4784d30], 0x4785a10: [0x4784d41, 0x4784d55],
        0x476f130: [0x47814b4], 0x476f010: [0x4785a77],
        0x47675c0: [0x476f157, 0x476f02f, 0x47656f4, 0x476587d, 0x4763e74, 0x476400d],
        0x4767140: [0x4767628, 0x4767640, 0x476765b],
    }.items():
        for pc in calls:
            data = im.read(pc, 5)
            require(data[0] == 0xe8 and displacement(pc, data, 1) == dest, f'branch {pc:#x}')
            out.append(dict(pc=pc, caller=im.fde(pc), instruction=data.hex(), callee=im.exact_fde(dest)))
    return out


def bind(im, units, start, code, obj, relocation, queue):
    off, kind, add, symbol = relocation
    name = stable(symbol[0])
    address = displacement(start, code, off) - (add+4)
    item = dict(offset=off, symbol=name, address=address)
    require(add in ((-4, 4, 52) if address in SLOTS else (-5,) if address == 0x450790 else (-4,)),
            f'addend {address:#x} {add}')
    if address in DIRECT:
        require(kind == (2 if address in (0x47634e0, 0x4763580) else 4)
                and DIRECT[address] in name, f'direct {address:#x}')
        item['destination'] = im.exact_fde(address)
    elif address in GOT:
        fragment, target = GOT[address]
        require(kind == 9 and fragment in name and im.relative()[address] == target,
                f'GOT {address:#x} {name}')
        item['destination'] = im.exact_fde(target)
        if fragment == '9drop_slow':
            child = units.func(obj, symbol)
            size = 24 if target == 0x5cff6a0 else 40
            require(b'\xbe'+struct.pack('<I', size) in child[3], 'Arc layout')
            item['allocation'] = size
    elif address in (0x64df568, 0x64df750, 0x63f0a50):
        slot = address
        if address == 0x63f0a50:
            stub = im.read(address, 6)
            require(kind == 4 and stub[:2] == b'\xff\x25', 'unwind PLT')
            slot = displacement(address, stub, 2)
        else:
            require(kind == 9, 'memory import')
        require(im.imports[slot] == name, 'dynamic import')
        item['import_slot'] = slot
    else:
        require(kind == 2, f'unexpected operand {address:#x}')
        owner, sec, pos = units.data(obj, symbol)
        data = owner.data[sec][pos:]
        refs = list(owner.rela(sec))
        if address in CONSTANTS:
            n = CONSTANTS[address]
            require(data[:n] == im.read(address, n), 'literal bytes')
            item['literal'] = data[:n].hex()
        elif address in SLOTS:
            fragment, size, init = SLOTS[address]
            require(fragment in name and data == im.read(address, size), 'lazy storage')
            (row,) = refs
            require(row[:3] == (0, 1, 0) and im.relative()[address] == init, 'initializer slot')
            item.update(initializer=stable(row[3][0]), target_init=im.exact_fde(init), data=data.hex())
        elif address in TABLES:
            require(data == im.read(address, 40) and [r[:3] for r in refs] == [(24, 1, 0), (32, 1, 0)],
                    'once table')
            item.update(table=data.hex(), methods=[])
            for (at, _, _, sym), dest in zip(refs, TABLES[address], strict=True):
                child = units.func(owner, sym)
                require(im.relative()[address+at] == dest and
                        ('vtable.shim' if at == 24 else 'call_once_force') in child[1], 'once method')
                item['methods'].append(dict(offset=at, child=stable(child[1]), target=dest))
                queue.append((dest, units, child))
        elif address in LOCATIONS:
            require(data == im.read(address, 24), 'Location bytes')
            (row,) = refs
            require(row[:3] == (0, 1, 0), 'file reference')
            files, section, at = units.data(owner, row[3])
            length = int.from_bytes(data[8:16], 'little')
            path = files.data[section][at:at+length]
            require(path == im.read(im.relative()[address], length), 'file bytes')
            item.update(path=path.decode(), line=int.from_bytes(data[16:20], 'little'),
                        column=int.from_bytes(data[20:], 'little'))
        else:
            raise ValueError(f'unbound data {address:#x}')
    return item


def row(im, units, pc, func, offset):
    obj, name, sec, src = func
    _, end = im.exact_fde(pc)
    target = im.read(pc, end-pc)
    rel = [dict(offset=o, kind=k, addend=a) for o, k, a, _ in obj.rela(sec)]
    result = dict(start=pc, end=end, target_body_sha256=sha(target), target=target.hex(),
                  binary=units.binary, symbol=stable(name), source_offset=offset,
                  source_size=len(src), source_body_sha256=sha(src), relocations=rel,
                  comparison=compare(src, target, rel) if len(src) == len(target) else None)
    return result


def run(directory):
    im = image()
    results = dict(target_sha256=SHA256, calls=edges(im), guards=reporter_data(im), records=[], alternatives=[])
    lib, local = Units(directory, 'tcp-reports'), Units(directory, 'getters')
    traffic = select(lib.group, '7Traffic3get', 0)
    compression = select(lib.group, '11Compression3get', 0)
    ctor = select(local.group, 'Stream$LT$S$GT$3new', 0)
    here = local.child(ctor, 66, '11Compression3get')
    require(local.child(ctor, 86, '11Compression3get')[1] == here[1], 'two LZ4 directions')
    other = local.child(ctor, 29, '7Traffic3get')
    require(local.child(ctor, 49, '7Traffic3get')[1] == other[1], 'two traffic directions')
    t = lib.child(traffic, 101, '11rustc_entry')
    c = lib.child(compression, 104, '11rustc_entry')
    ht, hc = lib.child(t, 40, '8hash_one'), lib.child(c, 32, '8hash_one')
    require(ht[1] == hc[1], 'shared hashing')
    rt, rc = lib.child(t, 288, '14reserve_rehash'), lib.child(c, 270, '14reserve_rehash')
    for reserve, second in [(rt, 990), (rc, 1006)]:
        for off in [597, second]:
            require(lib.child(reserve, off, '8hash_one')[1] == ht[1], 'growth hashing')
    write = lib.child(ht, 105, 'Hasher5write')
    for off in (129, 156):
        require(lib.child(ht, off, 'Hasher5write')[1] == write[1], 'same SipHash writer')
    require(ht[3][0x4d:0x51] == bytes.fromhex('0fb64606'), 'direction at +6')
    for off, length in [(96, 8), (120, 4), (147, 2)]:
        require(ht[3][off:off+5] == b'\xba'+length.to_bytes(4, 'little'), 'hash write length')
    queue = [(0x4781450, lib, traffic), (0x4785a10, local, here),
             (0x476f130, lib, t), (0x476f010, lib, c), (0x47675c0, lib, ht),
             (0x47654a0, lib, rt), (0x4763c20, lib, rc),
             (0x47634e0, lib, lib.child(rt, 936, 'FnOnce9call_once')),
             (0x4763580, lib, lib.child(rc, 952, 'FnOnce9call_once'))]
    for pc, x, y, name in [(0x4763750, 1627, 1668, 'prepare_resize'),
                            (0x4763690, 1648, 1689, 'rehash_in_place')]:
        first = lib.child(rt, x, name)
        require(first[1] == lib.child(rc, y, name)[1], 'shared growth cleanup')
        queue.append((pc, lib, first))
    raw, offset, nbytes, fields = [], 0, 0, 0
    for pc, units, func in queue:
        obj, _, sec, src = func
        info = row(im, units, pc, func, offset)
        require(info['comparison'] and info['comparison']['relocation_qualified'], f'extent or code {pc:#x}')
        data = bytes.fromhex(info['target'])
        rel = list(obj.rela(sec))
        info['bindings'] = [bind(im, units, pc, data, obj, r, queue) for r in rel]
        results['records'].append(info)
        raw.append(src.hex()+'\n')
        offset += len(src)
        masks = info['relocations']
        occupied = {i for o, *_ in rel for i in range(o, o+4)}
        for i in range(len(src)):
            if i in occupied:
                continue
            bad = bytearray(data)
            bad[i] ^= 1
            require(not compare(src, bad, masks)['relocation_qualified'], 'missed instruction change')
            nbytes += 1
        for operand in rel:
            bad = bytearray(data)
            bad[operand[0]] ^= 1
            require(compare(src, bad, masks)['relocation_qualified'], 'field not masked')
            try:
                bind(im, units, pc, bad, obj, operand, [])
            except ValueError:
                fields += 1
            else:
                raise ValueError('redirected operand accepted')
    require(len({r['start'] for r in results['records']}) == len(queue) == 19, 'unique extents')
    # Preserve the two contexts in full, including the opposite return ABI,
    # the alternate hashbrown specializations and the previously counted bodies.
    for pc, units, func in [(0x4785a10, lib, compression), (0x4781450, local, other),
                            (0x476f130, local, local.child(other, 101, '11rustc_entry')),
                            (0x476f010, local, local.child(here, 104, '11rustc_entry')),
                            (0x4784d00, local, ctor), (0x4767140, lib, write)]:
        item = row(im, units, pc, func, offset)
        if pc in (0x4784d00, 0x4767140):
            require(item['comparison']['relocation_qualified'], 'prior body')
        else:
            require(item['comparison'] is None, 'revisit alternate extent')
        results['alternatives'].append(item)
        raw.append(func[3].hex()+'\n')
        offset += len(func[3])
    results['summary'] = summarize([r['comparison'] for r in results['records']])
    results['controls'] = dict(instructions=nbytes, operands=fields)
    return results, ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result, code = run(args.directory)
    for name, data in [('records.json', json.dumps(result, indent=2)+'\n'), ('rebuilt.hex', code)]:
        if args.write:
            (HERE/name).write_text(data, encoding="utf-8")
        else:
            require((HERE/name).read_text(encoding="utf-8") == data, name+' differs')
    print(SHA256, result['summary'], result['controls'])
    for item in result['records'] + result['alternatives']:
        print(hex(item['start']), item['binary'], item['end']-item['start'], item['source_size'],
              item['comparison']['raw_equal_bytes'] if item['comparison'] else 'extent mismatch')
