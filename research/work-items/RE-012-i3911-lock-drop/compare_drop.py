"""Rebuild the lock destructor and follow its edges in two independent links."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-012-node115-rw-tracking-ctor'
sys.path.insert(0, str(BASE))
import check as elf

sha = lambda b: hashlib.sha256(b).hexdigest()
CTOR, BUILDER, DROP, OPTIONAL = 0x4771dc0, 0x567bc40, 0x5626340, 0x5643bf0
FREE, LINER, GUARD, OBSERVER = 0x635de30, 0x5635ef0, 0x15516f0, 0x5620af0
TARGETS = {
    DROP: (282, 'drop_in_place$LT$rw_tracking..Lock$GT$'),
    BUILDER: (259, 'rw_tracking4Lock13with_tracking'),
    CTOR: (421, 'model8Tracking3new'),
    OPTIONAL: (97, 'drop_in_place$LT$core..option..Option$LT$model..Tracking'),
}
ROLES = {
    0x1629690: 'boundary7utc_now', 0x5c842e0: 'Timespec3now', 0x47735c0: 'Display$GT$3fmt',
    0x141e3a0: 'format_inner', 0x1546700: 'boundary5start', 0x4763a50: 'hashbrown..raw..RawTable',
    FREE: '_rjem_sdallocx', LINER: 'boundary..Liner$GT$', GUARD: 'boundary..Guard$u20$as',
    OBSERVER: 'rw_tracking..Observer$u20$as', 0x5628d20: 'rw_tracking..State$u20$as',
    0x63f0a50: '_Unwind_Resume', 0x1680cab: 'panic_in_cleanup', 'memcpy': 'memcpy',
    **{a: tag for a, (_, tag) in TARGETS.items()},
}
EDGES = {
    DROP: [0x5628d20, FREE, GUARD, OBSERVER, OBSERVER, FREE, LINER, FREE,
           GUARD, OBSERVER, OBSERVER, OPTIONAL, 0x63f0a50, 0x1680cab],
    OPTIONAL: [FREE, LINER],
}
for previous in json.loads((BASE / 'records.json').read_text())['records']:
    EDGES[previous['start']] = [int(r['native_referent'], 16) if r['native_referent'].startswith('0x')
                                else r['native_referent'] for r in previous['bindings']]


def require(test, what):
    if not test:
        raise ValueError(what)


class Image:
    def __init__(self, path, native=False):
        self.blob = path.read_bytes()
        if native:
            require(sha(self.blob) == elf.SHA256, 'node digest')
        self.sec = elf.sections(self.blob)
        self.slots = elf.got_slots(self.blob, self.sec)
        if not native:
            self.syms = elf.symtab(self.blob, self.sec)
            self.names = {v: n for n, kind, _, v, z in self.syms if kind == 2 and z}

    def read(self, va, size):
        return elf.read_va(self.blob, self.sec, va, size)

    def section(self, name):
        s = self.sec[name]
        return self.blob[s['offset']:s['offset'] + s['size']]

    def frame(self, va):
        hdr = self.section('.eh_frame_hdr')
        require(hdr[:4] == bytes.fromhex('011b033b'), 'frame table encoding')
        base = self.sec['.eh_frame_hdr']['addr']
        count, = struct.unpack_from('<I', hdr, 8)
        lo, hi = 0, count
        while lo < hi:
            mid = (lo + hi) // 2
            entry, = struct.unpack_from('<i', hdr, 12 + 8*mid)
            if base + entry < va:
                lo = mid + 1
            else:
                hi = mid
        entry, delta = struct.unpack_from('<ii', hdr, 12 + 8*lo)
        require(base + entry == va, 'FDE start')
        eh = self.section('.eh_frame')
        addr = self.sec['.eh_frame']['addr']
        pos = base + delta - addr
        length, cie_delta = struct.unpack_from('<II', eh, pos)
        cie = elf.lsda.parse_cie(eh, pos + 12 - cie_delta, addr)
        fde, insn = elf.lsda.parse_fde(eh, pos + 8, cie, addr)
        require(fde['entry'] == va, 'FDE pointer')
        fde['bytes'] = eh[pos:pos+4+length].hex()
        fde['cfi'] = eh[insn:pos+4+length].hex()
        if fde['lsda']:
            table = elf.lsda.decode_lsda(self.section('.gcc_except_table'), fde['lsda']['value'],
                                         self.sec['.gcc_except_table']['addr'])
            header = table['header']
            length = header['call_site_table_offset'] + header['call_site_table_length']
            if header['ttype_offset'] is not None:
                require(header['ttype_offset'] < 128 and header['lpstart_encoding'] == 255,
                        'one-byte type offset following two encodings')
                length = 3 + header['ttype_offset']
            table['bytes'] = self.read(fde['lsda']['value'], length).hex()
            fde['sites'] = table
        return fde

    def function(self, tag):
        sym, = (s for s in self.syms if s[1] == 2 and tag in s[0] and s[4])
        n, _, _, va, size = sym
        rel = []
        for at, info, add in struct.iter_unpack('<QQq', self.section('.rela.text')):
            if va <= at < va + size:
                rel.append(dict(offset=at-va, kind=info & 0xffffffff, addend=add))
        return n, va, self.read(va, size), sorted(rel, key=lambda r: r['offset'])

    def edge(self, va, r):
        off, kind = r['offset'], r['kind']
        require(kind in (2, 4, 9), 'RELA kind')
        disp, = struct.unpack('<i', self.read(va + off, 4))
        slot = va + off + 4 + disp
        return slot, self.slots[slot] if kind == 9 else slot


def compare(native, link, address, known):
    size, tag = TARGETS[address]
    name, va, code, rel = link.function(tag)
    target = native.read(address, size)
    nf, bf = native.frame(address), link.frame(va)
    require(nf['range'] == bf['range'] == size == len(code), 'function extent')
    require(nf.get('sites') == bf.get('sites'), 'LSDA sites')
    require(bytes.fromhex(nf['cfi']).rstrip(bytes(1)) == bytes.fromhex(bf['cfi']).rstrip(bytes(1)), 'CFI')
    score = elf.bp.compare(code, target, rel)
    require(score['relocation_qualified'], tag)
    edges = []
    for r, expected in zip(rel, EDGES[address], strict=True):
        slot, dest = native.edge(address, r)
        place, compiled = link.edge(va, r)
        symbol = link.names.get(compiled, str(compiled))
        require(dest == expected, (tag, r, dest, expected))
        if dest in ROLES and dest != 0x63f0a50:
            require(ROLES[dest] in symbol, (hex(address), r, symbol))
        if dest in TARGETS:
            require(compiled == link.function(TARGETS[dest][1])[1], 'same-link referent')
        if dest == 0x63f0a50:
            for obj, pc in [(native, dest), (link, compiled)]:
                jump = obj.read(pc, 6)
                require(jump[:2] == b'\xff\x25' and
                        obj.slots[pc+6+struct.unpack_from('<i', jump, 2)[0]] == '_Unwind_Resume', 'PLT')
        if dest == 0x4491ed:
            require(native.read(dest, len(elf.TEMPLATE)) == link.read(compiled, len(elf.TEMPLATE))
                    == elf.TEMPLATE, 'template')
        if dest == 0x64965a8:
            for obj, p in [(native, dest), (link, compiled)]:
                require(elf.empty_table(obj.blob, obj.sec, obj.slots, p), 'empty map')
        require(known.setdefault(dest, compiled) == compiled, 'shared destination')
        edges.append(dict(**r, target_operand=slot, target=dest, source_operand=place,
                          source=compiled, source_symbol=symbol))
    require(len(known) == len(set(known.values())), 'referent bijection')
    return dict(start=address, end=address+size, source_va=va, source_size=size, symbol=name,
                target_body_sha256=sha(target), source_body_sha256=sha(code),
                target_bytes=target.hex(), source_bytes=code.hex(), relocations=rel, bindings=edges,
                target_fde=nf, source_fde=bf, comparison=score)


def run(native, directory):
    build = Image(directory / 'regular')
    known = {}
    drop, builder, ctor, optional = [compare(native, build, a, known) for a in TARGETS]
    require(known[0x64965b8] == known[0x64965a8]+16, 'second half of empty table')
    require(builder['bindings'][6]['offset'] == 0x567bd30+1-BUILDER, 'caller')
    drop.update(source_offset=0, function='drop', component='transport')
    other = Image(directory / 'reversed')
    name, va, neg, _ = other.function(TARGETS[DROP][1])
    require(len(neg) != drop['source_size'] or not elf.bp.compare(
        neg, bytes.fromhex(drop['target_bytes']), drop['relocations'])['relocation_qualified'],
        'swapped declaration order')
    helpers = []
    for addr in (0x5628d20, GUARD, OBSERVER, LINER):
        pc = known[addr]
        sym, = (s for s in build.syms if s[1] == 2 and s[3] == pc and s[4])
        nf = native.frame(addr)
        helpers.append(dict(target=addr, target_size=nf['range'], source=pc, source_size=sym[4],
                            symbol=sym[0], target_bytes=native.read(addr, nf['range']).hex(),
                            source_bytes=build.read(pc, sym[4]).hex()))
    return dict(target_sha256=elf.SHA256, records=[drop], already_registered=[builder, ctor, optional],
                helpers=helpers, swapped=dict(name=name, va=va, body=neg.hex(), size=len(neg)))


def controls(rec):
    code = bytes.fromhex(rec['source_bytes'])
    target = bytes.fromhex(rec['target_bytes'])
    fields = rec['relocations']

    def accepts(data):
        if len(data) != len(code) or not elf.bp.compare(code, data, fields)['relocation_qualified']:
            return False
        for edge in rec['bindings']:
            at = edge['offset']
            dest = DROP + at + 4 + struct.unpack_from('<i', data, at)[0]
            if dest != edge['target_operand']:
                return False
        return True

    require(accepts(target), 'original')
    for i in range(len(target)):
        require(not accepts(target[:i] + bytes([target[i] ^ 1]) + target[i+1:]), i)
    for bad in (target[1:], target + bytes(1), target[1:] + target[:1]):
        require(not accepts(bad), 'extent control')
    return code


def register(doc):
    spec = importlib.util.spec_from_file_location(
        'forwarders', HERE.parent / 'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(ROOT).as_posix()
    reg.LINK.ID = 'transport-lock-drop'
    reg.LINK.FUNCTIONS = {'drop': (DROP, 'ProfiledRwLock cleanup from with_tracking')}
    reg.SHARD = ROOT / 'research/byte-windows/fp-transport.json'
    pretty = reg.SHARD.read_text().startswith('{\n  "schema_version"')
    reg.register(doc)
    if pretty:
        reg.SHARD.write_text(json.dumps(json.loads(reg.SHARD.read_text()), indent=2, sort_keys=True) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    native = Image(elf.NODE, True)
    require(not (args.first/'regular').samefile(args.second/'regular'), 'distinct builds')
    doc = run(native, args.first)
    require(doc == run(native, args.second), 'build drift')
    drop, = doc['records']
    code = controls(drop)
    for name, raw in [('records.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('rebuilt.bin', code)]:
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
    if args.register:
        register(doc)
    print(HERE.name, elf.SHA256, 'two builds agree')
    for row in [drop, *doc['already_registered']]:
        c = row['comparison']
        print(hex(row['start']), c['bytes'], 'raw', c['raw_equal_bytes'], 'fields',
              len(row['bindings']), 'outside', c['equal_non_relocation_bytes'], '/',
              c['non_relocation_bytes'], 'LSDA ranges', len(row['target_fde'].get('sites', {}).get('call_sites', [])))
    print('Swapped header and state', doc['swapped']['size'], 'bytes rejected')
    print('Rejected 282 single-bit changes including all fields, short, long and shifted bodies')
    for r in doc['helpers']:
        print(hex(r['target']), 'source', r['source_size'], 'target', r['target_size'], 'uncredited')


if __name__ == '__main__':
    main()
