"""RE-009 #3910. Place the five node #115 row tracker initialisers. Static only."""
import argparse
from bisect import bisect_left
from functools import cache
import io
import json
from pathlib import Path
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
ORIGINAL = WORK/'RE-009-i3910-table-entry-count'
sys.path.insert(0, str(WORK/'RE-011-i3922-simulation-spawn'))
from spawn import byte_progress, check_plt, digest, direct, readers, require, unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CIE, PERSONALITY = 0x103d604, 0x64efa28
SLOT, HASH, ADDRESS, HUB1, HUB2 = 0x3704210, 0x3704880, 0x3704e80, 0x51eb7f0, 0x51ebd90
EVM, HUB = (SLOT, HASH, ADDRESS), (HUB1, HUB2)
# Verified inbound call sites. Only the instruction in the caller is used.
INBOUND = {
    SLOT: (0x3d49270, 0x3d49419, 1635),
    HASH: (0x3d48af0, 0x3d48c8e, 1523),
    ADDRESS: (0x3d49a60, 0x3d49c0d, 1543),
    HUB1: (0x57c5120, 0x57c52b0, 1438),
    HUB2: (0x57c49f0, 0x57c4b9b, 1438),
}
ROUTES = {
    SLOT: ('LtHash slot', 0x3c287d0, 0x3c28a6b, 0x452a5c0, 0x43c43a0),
    HASH: ('LtHash bytecode', 0x3c28a90, 0x3c28d10, 0x452a3e0, 0x3916360),
    ADDRESS: ('LtHash account', 0x3c28d80, 0x3c29062, 0x452a200, 0x38c3e70),
    HUB1: ('archive transaction hash', 0x5b57860, 0x5b57973, 0x4e3ab60, 0x5b57740),
    HUB2: ('archive block hash', 0x5b57860, 0x5b57909, 0x4e3c1e0, 0x57d00b0),
}
ENTRY = '5entry22Entry$LT$K$C$V$C$A$GT$14or_insert_with17h'
ACCESS = 0x1560a40
SHARDS = ('dep-native-libraries-01', 'dep-native-libraries-02', 'dep-rust-alloc-01',
          'dep-rust-core-01', 'dep-rust-std')
# Compiler name or suffix -> independently compiled component. These records
# contain the callee bytes. None has an extent inside a measured row tracker.
NAMES = {
    'rocksdb_readoptions_create': 0x5d34c90, 'rocksdb_create_iterator': 0x5d34520,
    'rocksdb_iter_seek': 0x5d34840, 'rocksdb_iter_valid': 0x5d34810,
    'rocksdb_iter_next': 0x5d348e0, 'rocksdb_iter_key': 0x5d34900,
    'rocksdb_iter_destroy': 0x5d347e0, 'rocksdb_readoptions_destroy': 0x5d34d20,
    '_rjem_malloc': 0x6355830, '_rjem_sdallocx': 0x635de30,
    'option13unwrap_failed': 0x1680c10, '18handle_alloc_error': 0x141e251,
    'panicking5panic': 0x1680e60, 'panicking16panic_in_cleanup': 0x1680cab,
    'futexNtB5_4Once4call': 0x5c87d50,
    'Timespec3now': 0x5c842e0, 'Timespec12sub_timespec': 0x5c84210,
}
# The eight different RocksDB calls are independently visible in this
# sibling iterator. These offsets name the four-byte field inside a call.
ITERATOR = 0x3d4a1f0
ROCKS_OFFSETS = {
    'rocksdb_readoptions_create': 117, 'rocksdb_create_iterator': 133,
    'rocksdb_iter_seek': 241, 'rocksdb_iter_valid': 350, 'rocksdb_iter_next': 341,
    'rocksdb_iter_key': 398, 'rocksdb_iter_destroy': 872, 'rocksdb_readoptions_destroy': 881,
}


@cache
def components():
    docs = {}
    starts = set(NAMES.values()) | {0x3d9e820}
    for shard in SHARDS:
        path = Path('research/byte-windows')/(shard+'.json')
        for w in json.loads(path.read_bytes())['windows']:
            if w['start'] in starts and w['target'] == 'node115':
                require(w['start'] not in docs, 'duplicate component')
                docs[w['start']] = w
    require(docs.keys() == starts, 'dependency windows')
    return docs


def selected(c, word, size=None):
    f, = [f for f in c.funcs if word in f[1][0] and (size is None or f[-1] == size)]
    return f


def exact_symbol(c, sym):
    f, = [f for f in c.funcs if sym.removeprefix('.text.') in f[1]]
    return f


def field_masks(f):
    o, _, sh, pos, length = f
    body, rels = o.body(sh, pos, length)
    masks = []
    for off, width in rels:
        kind, idx, add = o.relocations(sh)[pos+off]
        key, _, sec, value, _ = o.syms[idx]
        symbol = o.text(key) or ELFFile(io.BytesIO(o.data)).get_section(sec).name
        masks.append(dict(offset=off, kind=kind, width=width, addend=add, symbol=symbol))
    return body, masks


def i32(data, off):
    return struct.unpack_from('<i', data, off)[0]


def equivalent(raw, code, fields):
    return byte_progress.compare(raw, code, fields)['relocation_qualified']


def placed(start, body, fields):
    out = bytearray(body)
    for x in fields:
        off = x['offset']
        struct.pack_into('<i', out, off, x['symbol_va'] + x['addend'] - start - off)
    return bytes(out)


class Corpus:
    def __init__(self, path):
        self.objs = [unwind.Object(p.read_bytes()) for p in sorted(path.glob('probe.*.rcgu.o'))]
        self.funcs = [(o, *f) for o in self.objs for f in o.functions()]

    def section(self, obj, idx):
        key, _, sh, pos, _ = obj.syms[idx]
        if sh:
            return obj, sh, pos
        symbol = obj.text(key)
        ref, = [(o, sec, val) for o in self.objs for k, _, sec, val, _ in o.syms
                if sec and o.text(k) == symbol]
        return ref

    def extract(self, f):
        body, masks = field_masks(f)
        for x in masks:
            k = x['offset']
            require(x['kind'] in (2, 4, 9) and x['width'] == 4 and x['addend'] in (-4, 20)
                    and body[k:k+4] == bytes(4), 'tracker RELA')
        return body, {x['offset']: x for x in masks}


def data_section(corpus, f, offset):
    obj, _, sh, pos, _ = f
    kind, idx, _ = obj.relocations(sh)[pos+offset]
    require(kind == 2, 'PC32 data operand')
    return corpus.section(obj, idx)


def data_at(corpus, f, offset):
    obj, sec, pos = data_section(corpus, f, offset)
    return obj.section(sec)[pos:]


def nested(corpus, f, offset, length):
    obj, sec, pos = data_section(corpus, f, offset)
    kind, idx, delta = obj.relocations(sec)[pos]
    require(kind == 1, 'absolute object pointer')
    owner, child, val = corpus.section(obj, idx)
    return owner.section(child)[val+delta:val+delta+length]


def index_address(image, start):
    hdr = ELFFile(io.BytesIO(image.data)).get_section_by_name('.eh_frame_hdr')
    data, addr = hdr.data(), hdr['sh_addr']
    count = i32(data, 8)
    require(data[:4] == bytes.fromhex('011b033b') and 12+8*count == len(data), 'FDE index')
    idx = bisect_left(range(count), start-addr, key=lambda i: i32(data, 12+8*i))
    require(idx < count and addr+i32(data, 12+8*idx) == start, 'indexed function')
    return addr+i32(data, 16+8*idx)


def frame(f, image, target, a, lsda):
    """Rebase the original Rust frame. Its LSDA location comes from outside the run."""
    o, names, sh, pos, size = f
    obj = ELFFile(io.BytesIO(o.data))
    eh = obj.get_section_by_name('.eh_frame').data()
    rels = obj.get_section_by_name('.rela.eh_frame')
    symbols = obj.get_section(rels['sh_link'])
    entries = {x['r_offset']: (x['r_info_type'], symbols.get_symbol(x['r_info_sym']), x['r_addend'])
               for x in rels.iter_relocations()}
    base, = [k-8 for k, (kind, sym, delta) in entries.items()
             if (kind, sym['st_shndx'], sym['st_value'] + delta) == (2, sh, pos)]
    cf = base+4-i32(eh, base+4)
    end, cend = base+4+i32(eh, base), cf+4+i32(eh, cf)
    require({k for k in entries if base <= k < end or cf <= k < cend}
            == {cf+19, base+8, base+17}, 'frame operand set')
    typ, sym, delta = entries[cf+19]
    require((typ, sym.name, delta) == (2, 'DW.ref.rust_eh_personality', 0), 'personality')
    typ, sym, delta = entries[base+17]
    table = obj.get_section(sym['st_shndx'])
    require((typ, sym['st_value']+delta) == (2, 0) and
            table.name == '.gcc_except_table.' + names[0] and not
            obj.get_section_by_name('.rela'+table.name), 'LSDA object binding')
    source = o.frame(sh, pos)
    linked = target.frame(a)
    require(source['range'] == size and linked['cie_va'] == CIE and
            source['personality'] == 'rust_eh_personality' and
            not unwind.differences(source, linked) and source['sites'] == linked['sites']
            and source['filters'] == linked['filters'], 'complete CFI and LSDA')
    fde = index_address(image, a)
    cie_bytes = bytearray(eh[cf:cend])
    fde_bytes = bytearray(eh[base:end])
    struct.pack_into('<i', cie_bytes, 19, PERSONALITY-CIE-19)
    struct.pack_into('<ii', fde_bytes, 4, fde+4-CIE, a-fde-8)
    struct.pack_into('<i', fde_bytes, 17, lsda-fde-17)
    require(fde == linked['fde'] and lsda == linked['lsda_va'], 'frame linkage')
    require(cie_bytes == image.read(CIE, len(cie_bytes), '.eh_frame') and
            fde_bytes == image.read(fde, len(fde_bytes), '.eh_frame') and
            table.data() == image.read(lsda, table['sh_size'], '.gcc_except_table'),
            'placed metadata')
    return dict(cie=CIE, fde=fde, lsda=lsda, cie_object=eh[cf:cend].hex(),
                fde_object=eh[base:end].hex(), cie_hex=cie_bytes.hex(),
                fde_hex=fde_bytes.hex(), lsda_hex=table.data().hex(),
                cfi=source['cfa'].hex(), sites=source['sites'], filters=source['filters'])


class Tracker:
    def __init__(self, image, target):
        self.image, self.target, self.link = image, target, image.relative
        self.ro = ELFFile(io.BytesIO(image.data)).get_section_by_name('.rodata')
        self.literals = self.ro.data()
        self.witnesses = {}
        self.manual = Cs(CS_ARCH_X86, CS_MODE_64)
        self.manual.detail = True
        self.objects, self.templates, self.origins, self.runtime = {}, {}, {}, {}
        self.plt = check_plt(image)
        require(self.slot(0x5cad7b0) == PERSONALITY, 'unique personality')
        self.external()

    def witness(self, a):
        require(a not in INBOUND, 'a measured function cannot supply a binding')
        code = self.image.read(a, self.image.fdes[a]-a, '.text')
        self.witnesses.setdefault(hex(a), dict(size=len(code), sha256=digest(code)))
        return code

    def slot(self, dest):
        addr, = [k for k, v in self.link.items() if v == dest]
        return addr

    def unique(self, literal):
        require(self.literals.count(literal) == 1, 'ambiguous literal')
        return self.ro['sh_addr'] + self.literals.index(literal)

    def ref(self, a, offset):
        code = self.witness(a)
        hit, = [i for i in self.manual.disasm(code, a) if i.address + i.size == a+offset+4]
        require((hit.disp_size == 4 and hit.disp_offset+4 == hit.size)
                or (hit.imm_size == 4 and hit.imm_offset+4 == hit.size),
                f'witness operand {a:#x}+{offset} {hit.mnemonic} {hit.op_str}')
        dest = a + offset + 4 + i32(code, offset)
        self.witnesses[hex(a)].setdefault('fields', {})[hex(offset)] = dict(
            op=hit.mnemonic, instruction=hit.address, bytes=hit.bytes.hex(), destination=dest)
        return dest

    def external(self):
        # Validate compiler input and disjoint callee, including all previously
        # recorded masks. No old destination record for the measured five is read.
        for dest, w in components().items():
            src = w['source']
            raw = Path(src['path']).read_bytes()
            require(src['encoding'] == 'binary', 'dependency encoding')
            body = self.witness(dest)
            part = raw[src['offset']:src['offset']+len(body)]
            mask = w.get('relocations') or []
            if isinstance(mask, dict):
                obj = json.loads(Path(mask['path']).read_bytes())
                for k in mask['pointer']:
                    obj = obj[k]
                mask = obj
            require(w['end'] == dest+len(body) and digest(body) == w['target_body_sha256']
                    and digest(part) == src['body_sha256'] and equivalent(part, body, mask),
                    f"dependency {w['id']}")
            self.origins[hex(dest)] = dict(id=w['id'], source=src, mask=mask)
        for role, dest in NAMES.items():
            w = components()[dest]
            require(role in w['label'] or
                    (role == '18handle_alloc_error' and 'handle_alloc_error' in w['label']),
                    'registered symbol ' + role)
            is_direct = role.startswith('Timespec')
            address = dest if is_direct else self.slot(dest)
            self.runtime[role] = (4 if is_direct else 9, address)
            if role in ROCKS_OFFSETS:
                require(self.ref(ITERATOR, ROCKS_OFFSETS[role]) == address, 'RocksDB slot')
        bcmp, = [k for k, name in self.image.imports.items() if name == 'bcmp']
        require(bcmp == self.ref(ITERATOR, 441), 'bcmp import')
        self.runtime['bcmp'] = (9, bcmp)
        self.runtime['_Unwind_Resume'] = (4, self.plt['plt'])
        require(self.ref(0x51eb190, 863) == NAMES['Timespec12sub_timespec']
                and self.ref(0x51eb190, 88) == NAMES['Timespec3now'], 'elapsed clock')
        require(self.ref(0x3d4c6a0, 84) == 0x3d9e820, 'two-vector concat')


    def configure(self, c):
        # Determine the process-argument LazyLock, its force table and the
        # library source location from the disjoint cached_arguments accessor.
        f = selected(c, '16cached_arguments', 107)
        b, fields = field_masks(f)
        code = self.witness(ACCESS)
        require(equivalent(b, code, fields), 'argument summary accessor')
        bases = {}
        for x in fields:
            name = x['symbol']
            sym_va = self.ref(ACCESS, x['offset']) - x['addend'] - 4
            require(bases.setdefault(name, sym_va) == sym_va, 'accessor repeated field')
            x['symbol_va'] = sym_va
        require(len(bases) == 4 and placed(ACCESS, b, fields) == code, 'placed accessor')
        locs = {x['offset']: x for x in fields}
        self.access = {locs[k]['symbol']: locs[k]['symbol_va'] for k in (32, 61, 68)}
        require('build_mode9ARGUMENTS' in locs[32]['symbol'] and
                locs[32]['symbol_va'] == self.slot(0x1568de0) and
                locs[61]['symbol_va'] == self.slot(0x1568980)-24 == self.slot(0x155fd80)-32
                and locs[84]['symbol_va'] == self.runtime['futexNtB5_4Once4call'][1],
                'argument summary slots')
        self.templates.setdefault('accessor', dict(start=ACCESS, body=b.hex(), fields=fields,
                                                  placed_sha256=digest(code)))
        self.roles = {locs[k]['symbol']: role for k, role in
                      [(32, 'argument_cell'), (61, 'force_table'), (68, 'once_location')]}

    def data(self, c, f, a, field):
        k, name = field['offset'], field['symbol']
        raw = data_at(c, f, k)
        section = '.data.rel.ro'
        if name in self.access:
            dest = self.access[name]
            role = self.roles[name]
            reason = 'shared compiler symbol in cached_arguments'
            if role == 'argument_cell':
                section = '.data'
        elif len(raw) == 24:
            text = nested(c, f, k, int.from_bytes(raw[8:16], 'little'))
            if text.endswith(b'/rocksdb/src/db_iterator.rs'):
                role = 'rocksdb_location'
                origin, off = (ITERATOR, 935) if a in EVM else (0x51eb190, 1395)
            else:
                require(text.endswith(b'/alloc/src/collections/btree/node.rs'), 'BTree location')
                role = 'insert_location'
                origin, off = (0x3705490, 420) if a in EVM else (0x51ec330, 436)
            dest = self.ref(origin, off)
            reason = f'sibling location {origin:#x}+{off}'
        else:
            require(raw == b'assertion failed: idx < CAPACITY', 'node assertion')
            dest = self.unique(raw)
            require(dest == self.ref(0x3705490, 413) == self.ref(0x51ec330, 429),
                    'shared capacity assertion')
            section, role, reason = '.rodata', 'capacity', 'unique literal and both sibling assertions'
        require(raw == self.image.read(dest, len(raw), section), 'unrelocated ' + role)
        o, sh, val = data_section(c, f, k)
        rels = o.relocations(sh)
        require(val == 0, 'data symbol start')
        rec = dict(address=dest, role=role, section=section, raw=raw.hex(), pointers=[])
        if role.endswith('_location'):
            # Derive each filename pointer from the compiler bytes, never
            # from the target's Location pointer or the consumer displacement.
            _, size, line, col = struct.unpack('<QQII', raw)
            text = nested(c, f, k, size)
            ptr = self.unique(text)
            require(set(rels) == {0} and self.link[dest] == ptr, 'Location relocation')
            rec.update(line=line, column=col, path=text.decode())
            rec['pointers'].append(dict(offset=0, destination=ptr, length=size))
        elif role == 'capacity':
            require(not rels, 'constant')
        else:
            targets = ({0: (0x1568de0, 'FnOnce9call_once')} if role == 'argument_cell' else
                       {24: (0x1568980, 'FnOnce40call_once'), 32: (0x155fd80, 'Once15call_once_force')})
            require(set(rels) == set(targets), 'table RELAs')
            for off, (addr, token) in targets.items():
                kind, idx, add = rels[off]
                key, _, child, pos, _ = o.syms[idx]
                sym = o.text(key) or ELFFile(io.BytesIO(o.data)).get_section(child).name
                require((kind, add, pos) == (1, 0, 0) and token in sym and
                        self.link[dest+off] == addr, f'{role} pointer')
                helper = exact_symbol(c, sym)
                body, mask = field_masks(helper)
                linked = self.witness(addr)
                result = dict(offset=off, destination=addr, symbol=sym, object_bytes=len(body),
                              target_bytes=len(linked), object_sha256=digest(body))
                if role == 'argument_cell':
                    # The address and ABI are established. The argument
                    # collection loop remains a different compiler instance.
                    trim = [x['offset'] for x in mask if 'trim_matches' in x['symbol']]
                    actual = direct(self.image, addr, 0x150caf0, 2)
                    require(trim == [166, 2060] and actual == [0x1568e9c, 0x15695bb] and
                            len(body) != len(linked), 'initializer comparison')
                    result.update(object_trim_fields=trim, target_trim_calls=actual, matched=False)
                else:
                    require(equivalent(body, linked, mask), 'force callback')
                    result.update(matched=True, mask=mask)
                rec['pointers'].append(result)
        # Multiple references to a single data object must agree byte-for-byte.
        require(self.objects.setdefault(hex(dest), rec) == rec, 'constant alias disagreement')
        return dest, reason

    def matches(self, body, fields):
        # Every candidate is a full disjoint FDE. Exclude all five tracker
        # entries, including the other instance of the 32-byte hub key.
        return [start for start, end in self.image.fdes.items()
                if start not in INBOUND and end-start == len(body)
                and equivalent(body, self.image.read(start, len(body), '.text'), fields)]

    def local(self, c, a, name):
        if '6concat' in name:
            # The same-build compiler chooses different SIMD registers.
            # This binding comes from both the disjoint slot delete and
            # the independently verified Wave 4 concat implementation.
            h = exact_symbol(c, name)
            b, fields = field_masks(h)
            code = self.witness(0x3d9e820)
            diff = byte_progress.compare(b, code, fields)['non_relocation_difference_offsets']
            require(diff == [115, 120, 125, 129, 134, 137, 142], 'same-build concat')
            self.templates['concat'] = dict(start=0x3d9e820, object_sha256=digest(b),
                                            unmatched_same_build_offsets=diff)
            return self.ref(0x3d4c6a0, 84), 'slot delete and Wave 4 vector concat'
        func = exact_symbol(c, name)
        body, mask = field_masks(func)
        candidates = self.matches(body, mask)
        require(candidates, 'missing companion ' + name)
        # The linker has repeated identical templates. Distance is an
        # explicit copy-selection hypothesis, tested after placement.
        nearest = min(candidates, key=lambda x: (abs(x-a), x))
        if '10row_prefix' in name:
            witness, off = {SLOT: (0x3d4c6a0, 37), HASH: (0x3d48680, 19),
                            ADDRESS: (0x3d48970, 28)}.get(a, (0x57c4870, 19))
        elif '16insert_recursing' in name:
            # The two 32-byte insert copies have the same code outside
            # relocations. Identify their alloc/src/collections/btree/node.rs
            # copy by a second assertion site two Locations after line 670.
            location = self.ref(0x3705490, 420) if a in EVM else self.ref(0x51ec330, 436)
            compatible = [x for x in candidates if self.ref(x, len(body)-74) == location + 48]
            expected, = compatible
            require(expected == nearest, 'insert_recursing layout check')
            witness = None
        elif 'DBRawIteratorWithThreadMode' in name:
            witness, off = (0x51eb190, 1234) if a in HUB else (None, None)
        elif 'db_options..ReadOptions' in name:
            witness, off = (ITERATOR, 1034) if a in EVM else (0x51eb190, 1607)
        elif 'Vec$LT$u8$GT$$u3b$$u20$2$u5d' in name:
            witness, off = 0x3d4c6a0, 241
        else:
            require(a in HUB and '7row_key' in name, 'unknown local symbol ' + name)
            witness = None
        if witness is not None:
            chosen = self.ref(witness, off)
            reason = f'same-build helper and xref {witness:#x}+{off}'
        else:
            chosen = nearest
            reason = 'unique compiled FDE' if len(candidates) == 1 else 'nearest matching FDE'
        require(chosen in candidates, 'independent helper comparison ' + name)
        self.witness(chosen)
        if '7row_key' in name:
            require(self.ref(chosen, 19) == 0x57c4710, 'hub key invokes hub prefix')
        if '16insert_recursing' in name:
            # Same capacity assertion and neighboring Location family as
            # the next entry in the same BTreeMap instantiation group.
            known = self.ref(chosen, len(body)-74)
            require(self.link[known] == self.link[location] and
                    self.image.read(known+16, 8, '.data.rel.ro') == struct.pack('<II', 698, 9),
                    'insert node Location cluster')
            reason = 'compiled FDE with paired BTree Location cluster'
        if 'DBRawIteratorWithThreadMode' in name:
            require(self.ref(chosen, 23) == self.runtime['rocksdb_iter_destroy'][1] and
                    self.ref(chosen, 33) == self.runtime['rocksdb_readoptions_destroy'][1],
                    'iterator destructor')
        if 'db_options..ReadOptions' in name:
            require(self.ref(chosen, 23) == self.runtime['rocksdb_readoptions_destroy'][1],
                    'ReadOptions destructor')
        self.templates[hex(chosen)] = dict(symbol=name, size=len(body), object_sha256=digest(body),
                                           mask=mask, candidates=candidates, selection=reason)
        return chosen, reason

    def predict(self, a, c, f, fields):
        resolved = {}
        for k, field in fields.items():
            name, kind = field['symbol'], field['kind']
            if name in resolved:
                dest, reason = resolved[name]
            elif kind == 2:
                dest, reason = self.data(c, f, a, field)
            else:
                roles = [s for s in self.runtime if s in name]
                if roles:
                    role, = roles
                    actual_kind, dest = self.runtime[role]
                    require(actual_kind == kind, 'role and relocation type')
                    reason = ('unique dynamic slot ' if kind == 9 else 'direct function ') + role
                else:
                    require(kind == 4, 'unknown symbol ' + name)
                    dest, reason = self.local(c, a, name)
            resolved[name] = dest, reason
            field.update(symbol_va=dest, basis=reason)
        require(sorted(x['addend'] for x in fields.values() if 'build_mode9ARGUMENTS' in x['symbol'])
                == [-4, 20, 20], 'LazyLock base and both state operands')


    def evaluate(self, a, c, lsda, pos):
        caller, site, size = INBOUND[a]
        label, route, inbound, journal, encoder = ROUTES[a]
        self.witness(route)
        require(direct(self.image, route, caller, 1) == [inbound], 'storage writer route')
        owner = dict(label=label, route=route, inbound=inbound, journal=journal, encoder=encoder,
                     journal_calls=direct(self.image, caller, journal, 1),
                     encoder_calls=direct(self.image, caller, encoder, 2))
        require(direct(self.image, caller, a, 1) == [site] and
                self.image.fdes[a] == a + size, 'caller and FDE')
        seq = [i for i in self.manual.disasm(self.witness(caller), caller)
               if site-23 <= i.address <= site]
        require(seq[-1].address == site and seq[-1].mnemonic == 'call' and
                any(i.mnemonic == 'lea' and i.op_str.startswith('rdx,') for i in seq[:-1]),
                'row key argument')
        f = selected(c, ENTRY, size)
        body, fields = c.extract(f)
        require(len(fields) == (45 if a in EVM else 41), 'object field count')
        self.predict(a, c, f, fields)
        package = list(fields.values())
        final = placed(a, body, package)
        # Compare only after calculating every field. No measured code
        # operand may be a predictor, even for the other hub instance.
        code = self.image.read(a, size, '.text')
        stats = byte_progress.compare(body, code, package)
        require(stats['relocation_qualified'] and code == final, f'placed {a:#x}')
        for field in package:
            k = field['offset']
            field['placed_i32'] = i32(final, k)
            field['destination'] = field['symbol_va'] + field['addend'] + 4
            bad = dict(field, symbol_va=field['symbol_va']+1)
            wrong = placed(a, body, [bad if x is field else x for x in package])
            require(equivalent(wrong, code, package) and wrong != code, 'shifted binding')
        row = dict(start=a, end=a+size, owner=owner, source_offset=pos, source_size=size, symbol=f[1][0],
                   caller=caller, call=site, instructions=[dict(va=i.address, op=i.mnemonic,
                   operands=i.op_str, raw=i.bytes.hex()) for i in seq], raw=body.hex(),
                   raw_sha256=digest(body), source_body_sha256=digest(final),
                   target_body_sha256=digest(code), comparison=stats, placed_equal_bytes=size,
                   relocations=[], fields=package, metadata=frame(f, self.image, self.target, a, lsda))
        return row, final


def check_controls(path, rows, blob, image, objects):
    # These two negative builds come from the upstream row-tracker source.
    wrong_threshold = Corpus(path/'ctl_threshold')
    reversed_order = Corpus(path/'ctl_order')
    sizes = [f[-1] for f in reversed_order.funcs if ENTRY in f[1][0]]
    require(len(sizes) == 3 and not set(sizes) & {INBOUND[a][2] for a in EVM}, 'assignment order')
    threshold = {}
    flips = dict(code=0, exception=0, data=0, path=0)

    def exercise(raw, actual, kind):
        require(raw == actual, kind + ' baseline')
        for k in range(len(raw)):
            damaged = bytearray(raw)
            damaged[k] ^= 1
            require(damaged != actual, kind + ' bit flip')
        flips[kind] += len(raw)

    records = {r['start']: r for r in rows}
    for r in rows:
        a, size, pos = r['start'], r['source_size'], r['source_offset']
        actual = image.read(a, size, '.text')
        exercise(blob[pos:pos+size], actual, 'code')
        if a in EVM:
            neg, mask = wrong_threshold.extract(selected(wrong_threshold, ENTRY, size))
            result = byte_progress.compare(neg, actual, list(mask.values()))
            off, = result['non_relocation_difference_offsets']
            require(off == {SLOT: 0x33e, HASH: 0x2ee, ADDRESS: 0x301}[a], '5001 control')
            threshold[hex(a)] = dict(offset=off, actual=actual[off], alternate=neg[off])
        m = r['metadata']
        for part in ['fde', 'lsda'] + (['cie'] if a == SLOT else []):
            data = bytes.fromhex(m[part+'_hex'])
            section = '.gcc_except_table' if part == 'lsda' else '.eh_frame'
            exercise(data, image.read(m[part], len(data), section), 'exception')
    paths, pointers = set(), 0
    for rec in objects.values():
        data = bytes.fromhex(rec['raw'])
        exercise(data, image.read(rec['address'], len(data), rec['section']), 'data')
        for x in rec['pointers']:
            addr = rec['address'] + x['offset']
            dest = x['destination']
            # Alter the linked address and then compare the whole pointer map.
            bound = {rec['address'] + s['offset']: s['destination'] for s in rec['pointers']}
            observed = {k: image.relative[k] for k in bound}
            require(bound == observed and (bound | {addr: dest+1}) != observed,
                    'dynamic pointer shift')
            pointers += 1
            if 'path' in rec and dest not in paths:
                paths.add(dest)
                exercise(rec['path'].encode(), image.read(dest, x['length'], '.rodata'), 'path')
    # Symbol substitutions that all survive the original relocation masks.
    alternatives = []
    for a, role, wrong in [(SLOT, 'DBRawIteratorWithThreadMode', 0x3d55df0),
                           (SLOT, 'ARGUMENTS', 0x64f01d8),
                           (HASH, '16insert_recursing', 0x4c439f0),
                           (HASH, '10row_prefix', 0x57c4710),
                           (HUB1, '7row_key', 0x3d48680),
                           (HUB2, 'db_options..ReadOptions', 0x46eccb0),
                           (HUB2, '16insert_recursing', 0x34d9510)]:
        r = records[a]
        fields = r['fields']
        k = next(x['offset'] for x in fields if role in x['symbol'])
        altered = [dict(x, symbol_va=wrong) if x['offset'] == k else x for x in fields]
        bad = placed(a, bytes.fromhex(r['raw']), altered)
        actual = image.read(a, len(bad), '.text')
        require(equivalent(bad, actual, fields) and bad != actual, 'wrong target accepted')
        alternatives.append(dict(start=a, field=k, alternate=wrong))
    # Changing the Location copy keeps both the path and contents valid.
    for left, right in [(0x64938a8, 0x649e8d0), (0x6465080, 0x649a4b0)]:
        require(objects[hex(left)]['raw'] == objects[hex(right)]['raw'] and
                image.relative[left] == image.relative[right], 'Location twins')
        r = records[SLOT]
        changes = [dict(x, symbol_va=right) if x['symbol_va'] == left else x for x in r['fields']]
        bad = placed(SLOT, bytes.fromhex(r['raw']), changes)
        actual = image.read(SLOT, len(bad), '.text')
        require(equivalent(bad, actual, changes) and bad != actual, 'Location substitution')
        k, = [x['offset'] for x in changes if x['symbol_va'] == right]
        alternatives.append(dict(start=SLOT, field=k, alternate=right))
    # The two hub exception tables are byte-identical. Exchanging the two
    # addresses still changes the FDE. A payload-only check would miss it.
    for a, b in [(HUB1, HUB2), (HUB2, HUB1)]:
        x, y = records[a]['metadata'], records[b]['metadata']
        require(x['lsda_hex'] == y['lsda_hex'], 'hub LSDA twins')
        bad = bytearray.fromhex(x['fde_hex'])
        struct.pack_into('<i', bad, 17, y['lsda'] - x['fde'] - 17)
        require(bad != image.read(x['fde'], len(bad), '.eh_frame'), 'swapped LSDA')
    require(flips == dict(code=7577, exception=892, data=224, path=231) and pointers == 8,
            'control coverage')
    return dict(bit_flips=flips, dynamic_pointer_shifts=pointers, alternate_bindings=alternatives,
                field_shifts=sum(len(r['fields']) for r in rows), threshold=threshold,
                alternate_order_lengths=sorted(sizes), lsda_swaps=2)


def compare(directory, image, target):
    p = Tracker(image, target)
    blob, rows, anchors = bytearray(), [], []
    for group, starts, before, after in [('evm', EVM, 0x3704070, 0x3705490),
                                         ('hub', HUB, 0x51eb190, 0x51ec330)]:
        corpus = Corpus(directory/group)
        p.configure(corpus)
        left, right = target.frame(before), target.frame(after)
        require(left['cie_va'] == right['cie_va'] == CIE, 'neighboring CIE')
        cursor = left['lsda_va'] + ((len(left['lsda']) + 3) & ~3)
        anchors.append(dict(group=group, preceding=before, preceding_lsda=left['lsda_va'],
                            following=after, following_lsda=right['lsda_va']))
        for a in starts:
            row, final = p.evaluate(a, corpus, cursor, len(blob))
            cursor += len(row['metadata']['lsda_hex'])//2
            blob.extend(final)
            rows.append(row)
        require(cursor == right['lsda_va'], 'LSDA run end')
    prior = (ORIGINAL/'rebuilt.bin').read_bytes()
    require(prior == b''.join(bytes.fromhex(r['raw']) for r in rows), 'prior raw objects')
    checks = check_controls(directory, rows, blob, image, p.objects)
    inputs = [ORIGINAL/'table.rs', ORIGINAL/'count.rs', ORIGINAL/'rebuilt.bin',
              Path('src/node115-base/src/build_mode.rs'), WORK/'RE-011-i3922-simulation-spawn/spawn.py',
              Path('src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/include/rocksdb/c.h')]
    parent = WORK/'RE-009-node115-db-table-delete'
    inputs.extend([parent/'Cargo.toml', parent/'Cargo.lock', *sorted((parent/'rocks-sys').rglob('*.rs')),
                   parent/'rocks-sys/Cargo.toml'])
    hashes = {str(k): digest(k.read_bytes()) for k in inputs}
    hashes['build.sh'] = digest((HERE/'build.sh').read_bytes())
    return dict(target_sha256=SHA, inputs=hashes, records=rows, controls=checks,
                lsda_anchors=anchors, objects=p.objects, templates=p.templates,
                dependencies=p.origins, witnesses=p.witnesses, plt=p.plt,
                placed_sha256=digest(blob)), bytes(blob)


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument('first', type=Path)
    cli.add_argument('second', type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    require(not args.first.samefile(args.second), 'distinct builds')
    image = readers.Image()
    require(readers.SHA == digest(image.data) == SHA, 'node #115')
    target = unwind.load_target()
    doc, blob = compare(args.first, image, target)
    other, second = compare(args.second, image, target)
    require(blob == second and canonical(doc) == canonical(other), 'repeat comparison')
    output = HERE/'placed.bin'
    report = HERE/'records.json'
    if args.write:
        output.write_bytes(blob)
        report.write_text(json.dumps(doc, sort_keys=True, indent=2) + '\n')
    require(output.read_bytes() == blob and canonical(json.loads(report.read_bytes())) == canonical(doc),
            'packet replay')
    print('RE-009 #3910 node #115', SHA)
    for r in doc['records']:
        m, s = r['metadata'], r['comparison']
        print(f"{r['start']:#x}..{r['end']:#x} raw={s['raw_equal_bytes']} "
              f"outside={s['non_relocation_bytes']} fields={len(r['fields'])} "
              f"placed={r['placed_equal_bytes']}/{r['source_size']} residual={r['relocations']} "
              f"FDE={m['fde']:#x}+{len(m['fde_hex'])//2} LSDA={m['lsda']:#x}+{len(m['lsda_hex'])//2}")
    z = doc['controls']
    print('control flips', z['bit_flips'], 'shifted code fields', z['field_shifts'],
          'shifted data pointers', z['dynamic_pointer_shifts'], 'wrong symbols',
          len(z['alternate_bindings']), 'swapped LSDAs', z['lsda_swaps'])
    print('rejected assignment-order lengths', z['alternate_order_lengths'], '5001', z['threshold'])
    print('independent builds agree on', len(blob), 'placed bytes', digest(blob))


def canonical(doc):
    # ThinLTO creates private ".llvm.<number>" suffixes depending on
    # the build directory. Retain alias relationships and every other
    # byte of the two certificates. Symbol selection precedes this step.
    seen = {}

    def walk(value):
        if isinstance(value, list):
            return [walk(v) for v in value]
        if not isinstance(value, dict):
            return value
        result = {}
        for k, v in sorted(value.items()):
            if k == 'symbol' and '.llvm.' in v:
                name, suffix = v.rsplit('.llvm.', 1)
                require(suffix.isdecimal(), 'ThinLTO suffix')
                result[k] = (name, seen.setdefault(suffix, len(seen)))
            else:
                result[k] = walk(v)
        return result
    return walk(json.loads(json.dumps(doc)))


if __name__ == '__main__':
    main()
