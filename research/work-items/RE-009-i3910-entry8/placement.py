"""Bind the archive entry from compiler RELAs and disjoint #115 witnesses, before comparison."""
from pathlib import Path
import json
import struct
import sys

PACKETS = Path('research/work-items')
sys.path.insert(0, str(PACKETS/'RE-009-i3910-tracker-placement'))
import place as shared
from place import Corpus, digest, direct, equivalent, exact_symbol, field_masks, placed, require

HERE = Path(__file__).resolve().parent
START, END = 0x51eb190, 0x51eb7e9
ROUTE, CALLER = 0x5b57860, 0x5828a30
KEY, PREFIX, INSERT = 0x57c48f0, 0x57c4620, 0x4c3b250
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def window(image, w):
    """Recheck a complete, independently registered callee against its retained Rust body."""
    start, end, src = w['start'], w['end'], w['source']
    require((end <= START or END <= start) and image.fdes[start] == end, 'callee only')
    code = image.read(start, end-start, '.text')
    raw = Path(src['path']).read_bytes()
    require(src['encoding'] == 'binary', 'binary source')
    raw = raw[src['offset']:src['offset']+len(code)]
    fields = w.get('relocations') or []
    if isinstance(fields, dict):
        rec = json.loads(Path(fields['path']).read_bytes())
        for step in fields['pointer']:
            rec = rec[step]
        fields = rec
    require(digest(raw) == src['body_sha256'] and digest(code) == w['target_body_sha256']
            and equivalent(raw, code, fields), w['id'])
    return dict(id=w['id'], size=len(code), sha256=digest(code), source=src,
                unresolved_fields=len(fields))


def special_windows():
    for shard in ['fp-storage', 'dep-rust-alloc-01']:
        path = Path('research/byte-windows')/(shard+'.json')
        for w in json.loads(path.read_bytes())['windows']:
            if w['target'] == 'node115' and w['start'] in (KEY, PREFIX, INSERT):
                yield w


class Archive(shared.Tracker):
    """Reuse the ELF, data, callback and frame checks, excluding all subject reads."""

    def witness(self, a):
        end = self.image.fdes[a]
        require(end <= START or END <= a, 'subject cannot be a witness')
        code = self.image.read(a, end-a, '.text')
        self.witnesses.setdefault(hex(a), dict(size=len(code), sha256=digest(code)))
        return code

    def siblings(self):
        # Only the original unplaced objects and their compiler RELAs are used.
        prior = shared.ORIGINAL
        raw = (prior/'rebuilt.bin').read_bytes()
        records = json.loads((prior/'match.json').read_bytes())['records']
        twins = [r for r in records if r['start'] in shared.HUB]
        require([r['start'] for r in twins] == list(shared.HUB), 'hub siblings')
        roles = {}
        for r in twins:
            a, b = r['start'], r['source_offset']
            code = self.witness(a)
            body = raw[b:b+1438]
            mask = [dict(offset=x['offset'], width=4, kind=x['type'], addend=x['addend'])
                    for x in r['relocations']]
            require(len(mask) == 41 and digest(body) == r['source_body_sha256'] and
                    equivalent(body, code, mask), 'unplaced sibling')
            picked = {}
            for rel in r['relocations']:
                # No recorded destination is an input.
                off, kind, name = rel['offset'], rel['type'], rel['symbol']
                tokens = [k for k in (*shared.NAMES, 'bcmp', '_Unwind_Resume',
                                       'DBRawIteratorWithThreadMode', 'db_options..ReadOptions')
                          if k in name]
                if kind == 2:
                    key = {1217: 'rocksdb_location', 1248: 'capacity', 1255: 'insert_location',
                           1308: 'force_table', 1315: 'once_location'}.get(off, 'argument_cell')
                    require((key == 'argument_cell') == ('7STARTUP' in name), 'sibling cell')
                elif tokens:
                    key, = tokens
                else:
                    require(any(s in name for s in ['7row_key', '10row_prefix',
                                                     '16insert_recursing']), 'sibling variant')
                    continue
                address = self.ref(a, off) - rel['addend'] - 4
                require(picked.setdefault(key, (kind, address)) == (kind, address),
                        'sibling repeated role')
            if roles:
                require(roles == picked, 'different hub witnesses')
            roles = picked
        return roles

    def external(self):
        # The sibling placement packet used this entry for some of its checks.
        # Derive bindings afresh from the raw sibling object and external frames.
        self.peer = self.siblings()
        windows = dict(shared.components())
        windows.update({w['start']: w for w in special_windows()})
        require({KEY, PREFIX, INSERT} <= windows.keys(), 'key and BTree templates')
        for addr, w in windows.items():
            self.origins[hex(addr)] = window(self.image, w)
        for name, dest in shared.NAMES.items():
            require(name in windows[dest]['label'] or
                    name == '18handle_alloc_error' and 'handle_alloc_error' in windows[dest]['label'],
                    'callee label')
            self.runtime[name] = ((4, dest) if name.startswith('Timespec') else (9, self.slot(dest)))
        bcmp, = [k for k, name in self.image.imports.items() if name == 'bcmp']
        self.runtime['bcmp'] = (9, bcmp)
        self.runtime['_Unwind_Resume'] = (4, self.plt['plt'])
        require(all(self.peer[k] == v for k, v in self.runtime.items()), 'runtime sibling slots')
        require(direct(self.image, ROUTE, CALLER, 1) == [0x5b579af]
                and direct(self.image, CALLER, START, 1) == [0x5828b02], 'archive owner')
        require(direct(self.image, CALLER, KEY, 1) == [0x5828b78]
                and self.ref(KEY, 21) == PREFIX, 'direct key and prefix')
        self.witness(ROUTE)
        self.witness(CALLER)

    def data(self, c, f, a, field):
        off = field['offset']
        raw = shared.data_at(c, f, off)
        if len(raw) == 24:
            zero, length, line, col = struct.unpack('<QQII', raw)
            text = shared.nested(c, f, off, length)
            if text.endswith(b'/rocksdb/src/db_iterator.rs'):
                dest = self.peer['rocksdb_location'][1]
                obj, idx, val = shared.data_section(c, f, off)
                ptr = self.unique(text)
                require((zero, length, line, col, val) == (0, 64, 109, 51, 0)
                        and set(obj.relocations(idx)) == {0} and self.link[dest] == ptr
                        and self.image.read(dest, 24, '.data.rel.ro') == raw, 'iterator Location')
                self.objects[hex(dest)] = dict(role='rocksdb_location', raw=raw.hex(),
                                               path=text.decode(), pointer=ptr)
                return dest, 'unplaced sibling Location and unique compiler path'
            require(text.endswith((b'/alloc/src/collections/btree/node.rs',
                                   b'/std/src/sync/once.rs')), 'unexpected Location')
        dest, reason = super().data(c, f, a, field)
        role = self.objects[hex(dest)]['role']
        require(self.peer[role] == (2, dest), 'data role in both hub siblings')
        return dest, reason

    def local(self, c, a, name):
        if '16insert_recursing' in name:
            # Neighboring insert assertions identify the copy of the BTree template.
            chosen, reason = super().local(c, a, name)
            require(chosen == INSERT, 'matching BTree monomorphization')
            return chosen, reason
        if '7row_key' in name:
            chosen, reason = KEY, 'same table and height argument in the direct archive writer'
        elif '10row_prefix' in name:
            chosen, reason = PREFIX, 'direct call from the full key builder'
        else:
            key, = [s for s in ('DBRawIteratorWithThreadMode', 'db_options..ReadOptions') if s in name]
            chosen, reason = self.peer[key][1], 'both hub sibling destructors'
        body, mask = field_masks(exact_symbol(c, name))
        code = self.witness(chosen)
        matched = len(body) == len(code) and equivalent(body, code, mask)
        require(matched, 'same-build key or destructor template')
        self.templates[hex(chosen)] = dict(symbol=name, size=len(body), object_sha256=digest(body),
                                           mask=mask, matched=matched, selection=reason)
        return chosen, reason

    def bind(self, c):
        self.configure(c)
        f = shared.selected(c, shared.ENTRY)
        body, fields = c.extract(f)
        require(len(fields) == 41, 'entry fields')
        self.predict(START, c, f, fields)
        fields = list(fields.values())
        for x in fields:
            x['destination'] = x['symbol_va'] + x['addend'] + 4
        return f, body, fields
