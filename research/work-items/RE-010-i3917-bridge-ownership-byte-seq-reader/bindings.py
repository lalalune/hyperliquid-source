"""Bind exact object references to the freshly linked bridge probe."""
from hashlib import sha256
import io
import json
import re
import struct
from elftools.elf.elffile import ELFFile

ARCHIVE = 'df3066c70e5f2e721b593d0b0f346a4183e758984d553c698cf94e02bcaf85eb'
DISASSEMBLY = '75a96c87df5ce8942cdb79e636f4e24815344f494d825a8be3cf7a095223c927'
# Unlinked STT_FUNC sections selected by the three direct calls. Multiple
# Hash32 and EventType deserializers have identical generic name stems.
CALLEES = {
    237: (93, 'b6a6f120bd240c28f7eb6012060c956a543ab7e0894f496666d89b9712a184ee'),
    307: (114, '005d93e8e0a7c7f4bb0c83eefa7cd6a32ddd9758d0e849aba53dd5f0a3924f13'),
    501: (254, 'a13efddbe1f9df458255cfeb366fbda342dd95f7f6afaf1883fb23065b6f6349'),
}
FMT = '_ZN52_$LT$$RF$str$u20$as$u20$serde_core..de..Expected$GT$3fmt17hd1e8a40c130f78d1E'
PATH = b'/repo/src/node-runtime/vendor/serde_core-1.0.229/src/de/value.rs'
TEXT = b'struct EthEventId with 5 elements'


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(raw):
    return sha256(raw).hexdigest()


def archive(packet):
    data = (packet / 'observations.json').read_bytes()
    require(digest(data) == ARCHIVE, 'archived observations')
    require(digest((packet / 'original.tsv').read_bytes()) == DISASSEMBLY, 'archived instructions')
    return json.loads(data)


def spelling(live, saved):
    require(len(live) == len(saved) == 15, 'relocation count')
    for row, old in zip(live, saved):
        require(row[:3] == old[:3], 'relocation shape')
        off, _, _, name = row
        prior = old[3]
        if off in CALLEES:
            prefix = prior[:-17]
            require(prefix.endswith('17h') and re.fullmatch(re.escape(prefix) + '[0-9a-f]{16}E', name),
                    'Rust symbol changed')
        elif off == 634:
            require(re.fullmatch(r'anon\.[0-9a-f]{32}\.1\.llvm\.[0-9]+', name),
                    'anonymous location symbol changed')
        else:
            require(prior == name, 'unexpected symbol drift')


def verify_link(release, functions, symbol, raw, rows, saved):
    spelling(rows, saved['relocations'])
    require(len(raw) == saved['length'] and digest(raw) == saved['sha256'], 'source section drift')
    elf = ELFFile(io.BytesIO((release / 'bridge_record_probe').read_bytes()))
    symbols = {(s.name, s['st_value'], s['st_size']) for s in elf.get_section_by_name('.symtab').iter_symbols()
               if s['st_shndx'] != 'SHN_UNDEF' and s['st_size']}
    va, = [a for n, a, size in symbols if n == symbol and size == len(raw)]
    pointers = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_info_type'] == 8 and r['r_info_sym'] == 0}
    sections = [s for s in elf.iter_sections() if s['sh_flags'] & 2 and s['sh_type'] != 'SHT_NOBITS']

    def read(addr, size):
        matches = [s for s in sections if s['sh_addr'] <= addr and addr+size <= s['sh_addr']+s['sh_size']]
        require(len(matches) == 1, 'linked section')
        section, = matches
        at = addr - section['sh_addr']
        return section.data()[at:at+size]

    def check(body, refs):
        spelling(refs, saved['relocations'])
        cursor = 0
        for off, kind, add, name in refs:
            require(raw[cursor:off] == body[cursor:off] and raw[off:off+4] == bytes(4), 'linked opcode')
            cursor = off + 4
            dest = va + cursor + struct.unpack_from('<i', body, off)[0]
            if off in CALLEES:
                size, code_hash = CALLEES[off]
                require((name, dest, size) in symbols and functions.get(name) == [(size, code_hash)],
                        'wrong deserializer or invalid_length')
            elif off == 634:
                require((name, dest, 24) in symbols and dest in pointers, 'Location symbol or address')
                require(struct.unpack('<QII', read(dest+8, 16)) == (len(PATH), 1096, 17)
                        and read(pointers[dest], len(PATH)) == PATH, 'Location data')
            elif off == 640:
                require((name, pointers.get(dest), 25) in symbols, 'overflow panic')
            elif off in (31, 217, 456, 610, 647):
                require(dest in pointers and read(dest+8, 8) == struct.pack('<Q', len(TEXT))
                        and read(pointers[dest], len(TEXT)) == TEXT, 'expectation')
            else:
                require(off in (38, 224, 463, 617, 654) and read(dest, 24) == struct.pack('<QQQ', 0, 16, 8)
                        and (FMT, pointers.get(dest+24), 23) in symbols, 'expectation vtable')
        require(raw[cursor:] == body[cursor:], 'linked tail')

    body = read(va, len(raw))
    check(body, rows)

    def reject(candidate, refs):
        try:
            check(candidate, refs)
        except ValueError:
            return
        raise ValueError('accepted mutated binding')

    for off, _, _, _ in rows:
        bad = bytearray(body)
        bad[off] ^= 1
        reject(bad, rows)
    for k, row in enumerate(rows):
        if row[0] in (*CALLEES, 634):
            # A valid-looking identifier with a changed hash must still
            # name the very symbol referenced by the linked instruction.
            changed = [r.copy() for r in rows]
            name = row[3]
            pos = 5 if row[0] == 634 else -17
            changed[k][3] = name[:pos] + ('1' if name[pos] == '0' else '0') + name[pos+1:]
            reject(body, changed)
    # Redirect to a real sibling sharing the Hash32 name prefix.
    stem = next(row[3][:-17] for row in rows if row[0] == 501)
    other = sorted(a for n, a, size in symbols if n.startswith(stem) and size != CALLEES[501][0])
    require(other, 'missing Hash32 sibling')
    bad = bytearray(body)
    struct.pack_into('<i', bad, 501, other[0] - va - 505)
    reject(bad, rows)
    return dict(visit_seq=symbol, start=va, linked_sha256=digest(body), fields=len(rows),
                call_sections=CALLEES, displaced_rejections=15, wrong_symbols=4, wrong_siblings=1)
