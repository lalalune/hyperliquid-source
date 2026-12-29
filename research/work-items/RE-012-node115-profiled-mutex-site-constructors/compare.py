'''Compare the two ProfiledMutex<T>::new instances of node 115 (0x5ab20d0, 0x5ab1ce0) with probe links.'''
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('lock_drop', HERE.parent / 'RE-012-i3911-lock-drop/compare_drop.py')
cd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cd)
require, elf = cd.require, cd.elf
sha = lambda b: hashlib.sha256(b).hexdigest()

SYMBOL = 'ProfiledMutex$LT$T$GT$3new'
TARGETS = {  # node start: size, value drop in the node, compiled value drop symbol, closure vtable
    0x5ab20d0: (1062, 0x5a404e0, 'Value50$u20$as$u20$core..ops..drop..Drop$GT$4drop', 0x64baf48),
    0x5ab1ce0: (998, 0x5a44620, 'drop_in_place$LT$ip_semaphore_constructor..Value50b$GT$', 0x64baf18),
}
LABEL = 'net_utils ProfiledMutex<T>::new, profiled mutex named after its construction site'
ROLES = {  # node referent: substring of the compiled symbol it must bind to
    0x1508b00: 'node115_site_name', 0x154c700: 'node115_base7lock_id6LockId3new',
    0x59dbfb0: '6StringNtNt', 0x141e3a0: 'format_inner', 0x1548bb0: 'node115_observer_create',
    0x6355830: '_rjem_malloc', 0x635de30: '_rjem_sdallocx', 0x141e251: 'handle_alloc_error',
    0x141e264: 'raw_vec12handle_error', 0x5a50170: 'drop_in_place$LT$observer_layout..Observer$GT$',
    0x15516f0: 'LockId$u20$as$u20$core..ops..drop..Drop', 0x1680cab: 'panic_in_cleanup',
}
TEMPLATE = 0x438af2  # profiled_mutex/{}/acquire_all


class Vtables:
    def __init__(self, path):
        self.f = open(path, 'rb')
        self.e = ELFFile(self.f)
        self.rel = {}
        for s in self.e.iter_sections():
            if s.name == '.rela.dyn':
                for r in s.iter_relocations():
                    if r['r_info_type'] == 8:
                        self.rel[r['r_offset']] = r['r_addend']

    def word(self, va):
        if va in self.rel:
            return ('ptr', self.rel[va])
        for s in self.e.iter_segments():
            if s['p_type'] == 'PT_LOAD' and s['p_vaddr'] <= va < s['p_vaddr'] + s['p_filesz']:
                self.f.seek(s['p_offset'] + va - s['p_vaddr'])
                return ('int', struct.unpack('<Q', self.f.read(8))[0])
        raise ValueError(hex(va))

    def table(self, va):
        return [self.word(va + 8 * i) for i in range(6)]


def relocations(link, va, size):
    rel = [dict(offset=at - va, kind=info & 0xffffffff, addend=add)
           for at, info, add in struct.iter_unpack('<QQq', link.section('.rela.text')) if va <= at < va + size]
    return sorted(rel, key=lambda r: r['offset'])


def compare(native, link, nvt, lvt, address, known):
    size, value_drop, value_symbol, vtable = TARGETS[address]
    (name, _, _, va, _), = [s for s in link.syms if s[1] == 2 and SYMBOL in s[0] and s[4] == size]
    code, target = link.read(va, size), native.read(address, size)
    rel = relocations(link, va, size)
    nf, bf = native.frame(address), link.frame(va)
    require(nf['range'] == bf['range'] == size, 'function extent')
    require(nf.get('sites') == bf.get('sites'), 'LSDA sites')
    require(bytes.fromhex(nf['cfi']).rstrip(bytes(1)) == bytes.fromhex(bf['cfi']).rstrip(bytes(1)), 'CFI')
    score = elf.bp.compare(code, target, rel)
    require(score['relocation_qualified'], hex(address))
    roles = {**ROLES, value_drop: value_symbol}
    edges = []
    for r in rel:
        slot, dest = native.edge(address, r)
        place, compiled = link.edge(va, r)
        symbol = link.names.get(compiled, '') if isinstance(compiled, int) else compiled
        if dest in roles:
            require(roles[dest] in symbol, (hex(address), r, symbol))
        elif dest == 'memcpy':
            require(compiled == 'memcpy', 'memcpy')
        elif dest == 0x63f0a50:
            jump = link.read(compiled, 6)
            require(jump[:2] == bytes([0xff, 0x25]), 'PLT jump')
            require(link.slots[compiled + 6 + struct.unpack_from('<i', jump, 2)[0]] == '_Unwind_Resume', 'PLT')
        elif dest == TEMPLATE:
            t = native.read(dest, 31)
            require(t == link.read(compiled, 31) and t[1:].startswith(b'profiled_mutex/'), 'template')
        elif dest == 0x4592b0:
            require(native.read(dest, 8) == link.read(compiled, 8) == struct.pack('<d', 1.0), 'threshold 1.0')
        elif dest == vtable:
            nt, lt = nvt.table(dest), lvt.table(compiled)
            require(nt[1:3] == lt[1:3] == [('int', 24), ('int', 8)], 'closure size and alignment')
            require(nt[3][1] == 0x5a35410 and nt[4][1] == nt[5][1] == 0x5ab2500, 'node closure entries')
            require(lt[4] == lt[5] and 'closure' in link.names.get(lt[4][1], ''), 'probe closure entries')
            require('vtable.shim' in link.names.get(lt[3][1], ''), 'probe shim')
        elif dest in (0x64baa30, 0x64baa40):
            pass  # empty-table constant words; bound one to one below
        else:
            raise ValueError(('unexpected referent', hex(address), r, dest))
        require(known.setdefault(dest, compiled) == compiled, 'shared destination')
        edges.append(dict(**r, target_operand=slot, target=dest, source_operand=place, source=compiled,
                          source_symbol=symbol))
    return dict(start=address, end=address + size, source_va=va, source_size=size, symbol=name,
                target_body_sha256=sha(target), source_body_sha256=sha(code), target_bytes=target.hex(),
                source_bytes=code.hex(), relocations=rel, bindings=edges, target_fde=nf, source_fde=bf,
                comparison=score)


def run(native, nvt, directory):
    link, known = cd.Image(directory / 'probe-bin'), {}
    lvt = Vtables(directory / 'probe-bin')
    records = [compare(native, link, nvt, lvt, a, known) for a in TARGETS]
    require(len(known) == len(set(map(str, known.values()))), 'referent bijection')
    direct = cd.Image(directory / 'direct-bin')
    sizes = sorted(s[4] for s in direct.syms if s[1] == 2 and SYMBOL in s[0] and 'closure' not in s[0] and s[4])
    offset = 0
    for rec in records:
        rec.update(source_offset=offset, function='new', component='transport')
        offset += rec['source_size']
    return dict(target_sha256=elf.SHA256, records=records, direct_sizes=sizes)


def accepts(rec, data):
    code = bytes.fromhex(rec['source_bytes'])
    if len(data) != len(code) or not elf.bp.compare(code, data, rec['relocations'])['relocation_qualified']:
        return False
    return all(rec['start'] + e['offset'] + 4 + struct.unpack_from('<i', data, e['offset'])[0] == e['target_operand']
               for e in rec['bindings'])


def controls(rec):
    target = bytes.fromhex(rec['target_bytes'])
    require(accepts(rec, target), 'original')
    for i in range(len(target)):
        require(not accepts(rec, target[:i] + bytes([target[i] ^ 1]) + target[i + 1:]), i)
    for bad in (target[1:], target + bytes(1), target[1:] + target[:1]):
        require(not accepts(rec, bad), 'extent control')
    return bytes.fromhex(rec['source_bytes'])


def register(doc):
    spec = importlib.util.spec_from_file_location(
        'forwarders', HERE.parent / 'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(ROOT).as_posix()
    reg.LINK.ID = 'transport-profiled-mutex-site'
    reg.SHARD = ROOT / 'research/byte-windows/fp-transport.json'
    pretty = reg.SHARD.read_text(encoding="utf-8").startswith('{' + chr(10) + '  "schema_version"')
    reg.LINK.FUNCTIONS = {'new': (doc['records'][0]['start'], LABEL)}
    reg.register(doc)
    if pretty:
        reg.SHARD.write_text(json.dumps(json.loads(reg.SHARD.read_text(encoding="utf-8")), indent=2) + chr(10), encoding="utf-8")


def report(doc):
    for rec in doc['records']:
        c = rec['comparison']
        print(hex(rec['start']), c['bytes'], 'raw', c['raw_equal_bytes'], 'fields', len(rec['bindings']),
              'outside', c['equal_non_relocation_bytes'], '/', c['non_relocation_bytes'],
              'LSDA ranges', len(rec['target_fde'].get('sites', {}).get('call_sites', [])))
    print('direct-name control sizes', doc['direct_sizes'], 'rejected')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path, nargs='?')
    parser.add_argument('second', type=Path, nargs='?')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    native = cd.Image(elf.NODE, True)
    if args.first is None:
        doc = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
        body = b''
        for rec in doc['records']:
            require(native.read(rec['start'], rec['source_size']).hex() == rec['target_bytes'], 'node bytes')
            body += controls(rec)
        require(body == (HERE / 'rebuilt.bin').read_bytes(), 'rebuilt.bin')
        print('replay', HERE.name)
        report(doc)
        print('single-bit, short, long and shifted copies of both bodies rejected')
        return
    require(not (args.first / 'probe-bin').samefile(args.second / 'probe-bin'), 'distinct builds')
    nvt = Vtables(elf.NODE)
    doc = run(native, nvt, args.first)
    require(doc == run(native, nvt, args.second), 'build drift')
    require(all(s not in (998, 1062) for s in doc['direct_sizes']), 'direct-name control')
    body = b''.join(controls(rec) for rec in doc['records'])
    for name, raw in [('records.json', (json.dumps(doc, indent=2) + chr(10)).encode()), ('rebuilt.bin', body)]:
        if args.write:
            (HERE / name).write_bytes(raw)
        require((HERE / name).read_bytes() == raw, name)
    if args.register:
        register(doc)
    print(HERE.name, elf.SHA256, 'two builds agree')
    report(doc)
    print('single-bit, short, long and shifted copies of both bodies rejected')


if __name__ == '__main__':
    main()
