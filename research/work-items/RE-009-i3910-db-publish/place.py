"""Resolve linker inputs from #115 data, registered callees and *other* functions."""
import struct
from collections import defaultdict

import capstone
from byte_progress import digest, load_registry, require
from unwind_compare_115 import ROOT

# Fragment of a symbol in a rebuilt ELF relocation -> already registered #115 implementation.
DEST = {
    'DoubleEndedIterator9next_back': 'node115-std-5cab560',
    '10Components7as_path': 'node115-std-5c8e8c0',
    '8converts9from_utf8': 'node115-std-16815e0',
    '10DirBuilder7__create': 'node115-thinlto-5c8f4c0',
    '4base2fu6is_dir17h': 'node115-fp-storage-hub-1500a60',
    '4base2fu7is_file17h': 'node115-fp-storage-checkpoint-1500d20',
    '4base2fu2mv17h': 'node115-fp-storage-publication-1502da0',
    'ensure_dirs28_$u7b$$u7b$closure': 'node115-fp-foundation-record-writer-1500b90',
    '11sleep_retry11sleep_retry17h': 'node115-fp-storage-retries-15612a0',
    '4base6runner6unique17h': 'node115-foundation-registration-retry-1501360',
    '19write_bytes_to_file28_$u7b$$u7b$closure': 'node115-fp-storage-publication-15026e0',
    '3fmt6format12format_inner': 'node115-thinlto-141e3a0',
    '3fmt7Display3fmt': 'node115-foundation-restart-14fcb40',
    '_ZN44_$LT$$RF$T$u20$as$u20$core..fmt..Display': 'node115-sysroot-storage-shard-15ebba0',
    'LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..Display': 'node115-fp-foundation-bucket-limited_display',
    'anyhow..Error$GT$3msg17h': 'node115-foundation-anyhow-14cbdd0',
    'anyhow..Error$GT$4from17h': 'node115-vendored-crates-storage-restore-copy-14cca10',
    '5shlex5bytes6Quoter4join': 'node115-i3927-startup-join-15b0450',
    '2fs5write5inner': 'node115-w2-thinlto-5ca5110',
    '_rjem_sdallocx': 'node115-native-w3-tls-0320',
    '4Once4call': 'node115-std-5c87d50',
    '16panic_in_cleanup': 'node115-std-1680cab',
}
CFG = 'node115-fp-w4-17785f0'
TILDE = 'node115-foundation-tilde-expander-1500c10'
SHIM = 'node115-foundation-restart-150be10'
CALLBACK = 'node115-foundation-restart-15005d0'


def only(items, label):
    values = list(items)
    require(len(values) == 1, f'{label}: expected a unique match, found {len(values)}')
    return values[0]


def section(image, name):
    s = image.secs[name]
    return s['address'], image.data[s['offset']:s['offset'] + s['size']]


def unwind_plt(image):
    """Follow JUMP_SLOT -> dynamic symbol and identify its RIP-relative ff25 stub."""
    names = [s[0] for s in image._symtab('.dynsym', '.dynstr')]
    slots = struct.iter_unpack('<QQq', section(image, '.rela.plt')[1])
    slot = only((at for at, info, add in slots if info & 0xffffffff == 7 and not add
                 and names[info >> 32] == '_Unwind_Resume'), 'unwind import')
    base, text = section(image, '.plt')
    return only((base + p for p in range(0, len(text), 16) if text[p:p + 2] == b'\xff\x25'
                 and base + p + 6 + struct.unpack_from('<i', text, p + 2)[0] == slot), 'unwind stub')


class Layout:
    """No target-window instruction operand is an input to placement."""

    def __init__(self, image, starts):
        registry = load_registry(ROOT, 'research/byte-windows.json')
        needed = set(DEST.values()) | {CFG, TILDE, SHIM, CALLBACK}
        refs = {}
        excluded = [(a, image.fdes[a]['end']) for a in starts.values()]

        def other(a, end):
            require(all(end <= lo or a >= hi for lo, hi in excluded), 'external witness intersects subject')
            return image.body(a, end - a)

        for w in registry['windows']:
            key = w['id']
            if key in needed:
                require(key not in refs and w['target'] == 'node115', 'registry reference')
                require(digest(other(w['start'], w['end'])) == w['target_body_sha256'], key)
                refs[key] = w['start']
        require(set(refs) == needed, 'missing registered helper ' + repr(needed - refs.keys()))
        self.registry = refs
        self.symbols = {part: (key, refs[key]) for part, key in DEST.items()}
        for name in ('tmp_path', 'write_bytes_to_file'):
            self.symbols[f'4base2fu{len(name)}{name}17h'] = ('this packet ' + name, starts[name])

        # The selected RIP operands are witnesses in other FDEs, not inferred from our windows.
        disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        disassembler.detail = True
        self.witnesses = {}

        def witness(a, ip, op):
            body = other(a, image.fdes[a]['end'])
            i = only((ins for ins in disassembler.disasm(body, a) if ins.address == ip), str(ip))
            require(i.mnemonic == op and '[rip' in i.op_str and i.disp_size == 4, 'witness instruction')
            dest = ip + i.size + i.disp
            self.witnesses[hex(ip)] = [hex(a), bytes(i.bytes).hex(), op, i.op_str, hex(dest)]
            return dest

        got, table = section(image, '.got')
        slots = defaultdict(list)
        self.relative = {}
        for at, info, value in struct.iter_unpack('<QQq', section(image, '.rela.dyn')[1]):
            if info == 8:  # R_X86_64_RELATIVE, symbol zero
                require(at not in self.relative, 'duplicate relative relocation')
                self.relative[at] = value
                if got <= at < got + len(table):
                    slots[value].append(at)
        self.got = {a: places[0] for a, places in slots.items() if len(places) == 1}
        mv = refs[DEST['4base2fu2mv17h']]
        runner = self.relative[witness(mv, 0x1502e91, 'call')]
        require(runner in image.fdes and runner == 0x1535fd0, 'runner in mv')
        self.symbols['4base6runner3run17h'] = ('mv runner via 0x1502e91', runner)
        self.plt = unwind_plt(image)
        config = self.relative[witness(refs[TILDE], 0x1500c8f, 'mov')]
        data, static = section(image, '.data')
        require(data <= config < data + len(static) - 84 and self.relative[config] == refs[CFG]
                and struct.unpack_from('<I', static, config - data + 80) == (3,), 'StaticConfig initializer')
        self.symbols['13static_config13STATIC_CONFIG'] = ('tilde config via 0x1500c8f', config)
        self.vtable = witness(refs[TILDE], 0x1500cec, 'lea')
        self.location = witness(refs[TILDE], 0x1500cf3, 'lea')
        self.data = section(image, '.data.rel.ro')
        self.ro = section(image, '.rodata')
        # Short literals share a single run with the sibling move command.
        words = b'-R-alcpmvtmp'
        labels = struct.pack('<3d', 1.0, 5.0, 30.0) + b'copy_file'
        self.aliases = {s: self.unique(words) + words.index(s) for s in (b'-R', b'-al', b'cp', b'tmp')}
        self.aliases[labels[:24]] = self.unique(labels)
        self.aliases[labels[24:]] = self.unique(labels) + 24
        self.aliases[b'\xc0\0'] = witness(mv, 0x1502f30, 'lea')
        path = witness(0x15a20a0, 0x15a212f, 'lea')
        require(witness(0x15ae430, 0x15ae4e4, 'lea') == path, 'independent path formatters')
        self.aliases[b'\xc0\x01/\xc0\x01/\xc0\0'] = path

    def unique(self, data):
        base, ro = self.ro
        pos = ro.find(data)
        require(pos >= 0 and ro.find(data, pos + 1) < 0, 'ambiguous literal ' + data.hex())
        return base + pos

    def descriptor(self, row):
        raw = bytes.fromhex(row['data_hex'])
        nested = row['pointers']
        if len(raw) == 24:
            require(len(nested) == 1 and nested[0]['offset'] == 0, 'Once Location file pointer')
            name = nested[0]['file'].encode()
            require(self.relative[self.location] == self.unique(name)
                    and raw == struct.pack('<QQII', 0, len(name), 219, 20), 'Once Location')
            dest, label = self.location, 'Once Location via 0x1500cf3'
        else:
            require(raw == struct.pack('<5Q', 0, 8, 8, 0, 0) and len(nested) == 2, 'Once table shape')
            for entry, (at, text, key) in zip(nested, [(24, 'vtable.shim', SHIM), (32, 'call_once_force', CALLBACK)]):
                require(entry['offset'] == at and text in entry['symbol']
                        and self.relative[self.vtable + at] == self.registry[key], 'Once method')
            dest, label = self.vtable, 'Once vtable via 0x1500cec'
        base, relro = self.data
        require(dest >= base and relro[dest - base:dest - base + len(raw)] == raw, label)
        return dest, label

    def resolve(self, row):
        symbol, kind = row['symbol'], row['type']
        require(kind in (2, 4, 9) and row['addend'] == -4, 'unexpected relocation')
        if 'data_hex' in row:
            require(kind == 2 and 'anon.' in symbol, 'constant reference')
            if 'pointers' in row:
                value, basis = self.descriptor(row)
            else:
                literal = bytes.fromhex(row['data_hex'])
                if literal in self.aliases:
                    value, basis = self.aliases[literal], 'shared literal'
                else:
                    value, basis = self.unique(literal), 'unique literal'
                base, ro = self.ro
                require(value >= base and ro[value - base:value - base + len(literal)] == literal, basis)
        elif symbol == '_Unwind_Resume':
            require(kind == 4, 'PLT call')
            value, basis = self.plt, 'PLT _Unwind_Resume'
        else:
            basis, value = only((x for part, x in self.symbols.items() if part in symbol), symbol)
        dest = self.got[value] if kind == 9 else value
        return {'destination': dest, 'referent': value, 'basis': basis}
