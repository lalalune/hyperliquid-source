"""MIT. RE-007 #3920. Place the HIP-3 update with both candidate FDEs withheld."""
from bisect import bisect_right
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

import capstone

sys.path.insert(0, 'tools')
from byte_progress import compare
from elf_index import sections

HERE = Path(__file__).resolve().parent
P = Path("research/work-items/RE-007-node115-i3920-step2-bindings")
B = P.parent / "RE-007-node115-i3920-step2-b"
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
APPLY, RING = 0x448cad0, 0x454e780
OMIT = {APPLY: 634, RING: 1292}


def sha(b):
    return sha256(b).hexdigest()


def witness(packet, off, n, digest):
    with (P.parent / packet / "linked-code.bin").open("rb") as f:
        f.seek(off)
        raw = f.read(n)
    if not (len(raw) == n and sha(raw) == digest):
        raise AssertionError()
    return raw


def occurrences(b, word):
    pos = b.find(word)
    while pos >= 0:
        yield pos
        pos = b.find(word, pos + 1)


class Image:
    def __init__(self, raw):
        s = {v['name']: v for v in sections(raw)}
        self.addr = {name: v['address'] for name, v in s.items()}

        def section(k):
            start = s[k]['offset']
            return raw[start:start + s[k]['size']]

        self.start = self.addr['.text']
        self.text = bytearray(section('.text'))
        for a, n in OMIT.items():
            pos = a - self.start
            if not (0 <= pos <= len(self.text) - n):
                raise AssertionError()
            self.text[pos:pos+n] = bytes(n)
        hdr = self.addr['.eh_frame_hdr']
        header = section('.eh_frame_hdr')
        eh = section('.eh_frame')
        if not (header[:4].hex() == '011b033b'):
            raise AssertionError()
        self.fdes = {}
        for pc, frame in struct.iter_unpack('<ii', header[12:]):
            a = hdr + pc
            if not self.start <= a < self.start + len(self.text):
                continue
            ptr = hdr + frame + 8
            delta, n = struct.unpack_from('<iI', eh, ptr - self.addr['.eh_frame'])
            if not (ptr + delta == a):
                raise AssertionError()
            self.fdes[a] = n
        if not (all(self.fdes[a] == n for a, n in OMIT.items())):
            raise AssertionError()
        self.starts = sorted(self.fdes)
        self.plt = section('.plt')
        self.ro = section('.rodata')
        self.got = range(self.addr['.got'], self.addr['.got'] + len(section('.got')))
        names, syms = section('.dynstr'), section('.dynsym')
        self.slots = {}
        for part in ('.rela.plt', '.rela.dyn'):
            for slot, info, add in struct.iter_unpack('<QQq', section(part)):
                index = struct.unpack_from('<I', syms, 24 * (info >> 32))[0]
                symbol = names[index:names.index(b'\0', index)].decode()
                self.slots[slot] = (info & 0xffffffff, symbol, add)
        self.cpu = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.cpu.detail = True

    def body(self, a):
        n = self.fdes[a]
        if not (all(a+n <= x or x+k <= a for x, k in OMIT.items())):
            raise AssertionError()
        i = a - self.start
        return self.text[i:i+n]

    def instructions(self, a):
        code = self.body(a)
        items = list(self.cpu.disasm(code, a))
        if not (sum(i.size for i in items) == len(code)):
            raise AssertionError()
        return items

    def resume(self):
        slot, = [k for k, v in self.slots.items() if v == (7, '_Unwind_Resume', 0)]
        base = self.addr['.plt']
        stub, = [base+i for i in occurrences(self.plt, b'\xff\x25')
                 if base+i+6+struct.unpack_from('<i', self.plt, i+2)[0] == slot]
        if not ((stub - base) % 16 == 0):
            raise AssertionError()
        return stub

    def release(self):
        code = witness('RE-002-node115-jemalloc-source-link', 84307, 165,
                       '714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61')
        dest, = [a for a, n in self.fdes.items() if n == len(code) and self.body(a) == code]
        slot, = [k for k, v in self.slots.items() if k in self.got and v == (8, '', dest)]
        return slot

    def donor(self):
        # Match authored error messages to full strings, then decode FDEs
        # containing RIP-relative MOVUPS loads of their initial bytes.
        source = (B / 'update.rs').read_text()
        messages = re.findall(r'Error::Invalid\("([^"]+)"\.into\(\)\)', source)
        if not (len(set(messages)) == 3):
            raise AssertionError()
        words = {}
        for message in messages:
            off, = occurrences(self.ro, message.encode())
            words[self.addr['.rodata'] + off] = message
        owners = set()
        for match in re.finditer(rb'\x0f\x10[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', self.text):
            i = match.start()
            if i + 7 > len(self.text):
                continue
            pc = self.start + i
            if pc + 7 + struct.unpack_from('<i', self.text, i+3)[0] in words:
                a = self.starts[bisect_right(self.starts, pc)-1]
                if pc < a + self.fdes[a]:
                    owners.add(a)
        winners = {}
        for a in owners:
            sites = {}
            for i in self.instructions(a):
                if i.mnemonic != 'movups':
                    continue
                op = i.operands[-1]
                if op.type != capstone.CS_OP_MEM or op.mem.base != capstone.x86.X86_REG_RIP:
                    continue
                dest = i.address + i.size + op.mem.disp
                if dest in words:
                    sites[dest] = i.address
            if sites.keys() == words.keys():
                winners[a] = sites
        owner, = winners
        calls = {i.address: i.operands[0].imm for i in self.instructions(owner)
                 if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM}
        return owner, winners[owner], calls


def resolve(raw, obj):
    img = Image(raw)
    donor, sites, calls = img.donor()
    loop = obj['unmatched'][0]['raw']
    vec = obj['support_only'][0]['raw']
    tree = obj['unmatched'][2]['raw']
    if not ('7changed17' in loop['symbol']):
        raise AssertionError()
    for child in (vec, tree):
        if not (any(r[3].removeprefix('.text.') == child['symbol'] for r in loop['rela'])):
            raise AssertionError()

    # Use the same Rust deque destructor outside its four-byte fields.
    deque_bytes = bytes.fromhex(vec['hex'])
    fields = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in vec['rela']]
    tree_bytes = witness('RE-002-node115-hashbrown-residual-folds-link', 20838, 905,
                         '0a92be377cc4e33b8f5c7ff42b73284ba41b9c3c20e123917e605afe50d88685')
    vec_site, = [site for site, dest in calls.items()
                 if img.fdes.get(dest) == len(deque_bytes)
                 and compare(deque_bytes, img.body(dest), fields)['relocation_qualified']]
    tree_site, = [site for site, dest in calls.items()
                  if img.fdes.get(dest) == len(tree_bytes) and img.body(dest) == tree_bytes]
    bindings = {loop['symbol']: (4, donor), vec['symbol']: (4, calls[vec_site]),
                tree['symbol']: (4, calls[tree_site]), '_rjem_sdallocx': (9, img.release()),
                '_Unwind_Resume': (4, img.resume())}
    base = obj['windows'][0]['raw']
    buf = bytearray.fromhex(base['hex'])
    resolved = []
    for offset, kind, add, symbol in base['rela']:
        need, dest = bindings[symbol.removeprefix('.text.')]
        if not (need == kind and add == -4 and buf[offset:offset+4] == bytes(4)):
            raise AssertionError()
        struct.pack_into('<i', buf, offset, dest + add - (APPLY + offset))
        resolved.append(dict(offset=offset, kind=kind, addend=add, symbol=symbol, destination=dest))
    if not (len(resolved) == 8):
        raise AssertionError()
    return bytes(buf), dict(donor=donor, literal_refs=sites, deque_call=vec_site,
                            iterator_call=tree_site, bindings=resolved)


def encode(value):
    return (json.dumps(value, indent=2) + '\n').encode()


def main():
    if not __debug__ or sys.argv[1:] not in ([], ['--record']):
        raise SystemExit('Use Python with assertions enabled. --record is for initial capture.')
    raw = NODE.read_bytes()
    if not (sha(raw) == SHA):
        raise AssertionError()
    obj = json.loads((B / 'records.json').read_bytes())
    if not (obj['target_sha256'] == SHA):
        raise AssertionError()
    placed, proof = resolve(raw, obj)
    text, = [s for s in sections(raw) if s['name'] == '.text']
    shift = text['offset'] - text['address']
    test = bytearray(raw)
    for a, n in OMIT.items():
        test[a+shift:a+shift+n] = b'\xcc' * n
    if not (resolve(test, obj) == (placed, proof)):
        raise AssertionError()
    del test
    target = raw[APPLY+shift:APPLY+shift+len(placed)]
    if not (len(placed) == OMIT[APPLY] and placed == target):
        raise AssertionError()
    for r in proof['bindings']:
        bad = bytearray(placed)
        struct.pack_into('<i', bad, r['offset'], r['destination'] + 1 - 4 - APPLY - r['offset'])
        if not (bad != target):
            raise AssertionError()
    print('node #115', SHA)
    print('donor', hex(proof['donor']), 'drop calls', hex(proof['deque_call']), hex(proof['iterator_call']))
    print('634/634 placed, both ranges withheld, eight destination shifts rejected')

    rows = json.loads((B/'candidates.json').read_bytes())['windows']
    if not ([r['start'] for r in rows] == [APPLY, RING]):
        raise AssertionError()
    src = (B/'bodies.bin').read_bytes()
    if not (src[:634] == bytes.fromhex(obj['windows'][0]['raw']['hex'])):
        raise AssertionError()
    if not (sha(target) == rows[0]['target_body_sha256']):
        raise AssertionError()
    gaps = bytearray()
    specs = [('dex-registry', 'HIP-3 sub-deployer change loop', 'changed', 2241, 2196),
             ('foundation', 'L1Map::retain over sub-deployer sets', 'retain', 1076, 1381)]
    for i, (owner, label, role, n, m) in enumerate(specs):
        gap = obj['unmatched'][i]
        a, b = gap['frame']['start'], gap['frame']['end']
        code = bytes.fromhex(gap['raw']['hex'])
        full = raw[a+shift:b+shift]
        if not (len(code) == n != m == len(full) == b-a):
            raise AssertionError()
        if not (sha(code) == gap['raw']['sha256'] and full.hex() == gap['target_hex']):
            raise AssertionError()
        if not (role in gap['raw']['symbol']):
            raise AssertionError()
        if not (any(x[3].removeprefix('.text.') == gap['raw']['symbol'] for x in
                   (obj['windows'][0] if not i else obj['unmatched'][0])['raw']['rela'])):
            raise AssertionError()
        rows.append(dict(id=f'node115-i3920-sub-deployers-{role}-{a:x}', component=owner,
                         target='node115', start=a, end=b, label=f'{label} ({a:#x}, unequal extents)',
                         source_kind='first-party clean-room rebuild', comparison_mode='extent-mismatch',
                         target_body_sha256=sha(full), relocations=None, evidence=str(B/'records.json'),
                         boundary_basis='Complete #115 .text FDE and Rust 1.95.0 STT_FUNC in the verified apply to retain chain',
                         source=dict(path=str(P/'unmatched.bin'), encoding='binary', offset=len(gaps),
                                     length=n, body_sha256=sha(code))))
        gaps.extend(code)
        print(hex(a), role, 'source', n, 'target', m, 'unaligned')
    prior = rows[0]
    linked = prior | dict(prior_candidate=prior, relocations=None, evidence=str(P/'records.json'),
                          source_kind='Rust 1.95.0 object placed with disjoint change-loop witnesses',
                          boundary_basis='Complete #115 FDE and STT_FUNC. All eight fields resolved with apply and ring FDEs withheld',
                          source=dict(path=str(P/'placed.bin'), encoding='binary', offset=0,
                                      length=len(placed), body_sha256=sha(placed)))
    evidence = dict(node115=SHA, inputs={name: sha((B/name).read_bytes()) for name in
                    ('records.json', 'bodies.bin', 'candidates.json', 'update.rs')}, proof=proof)
    for name, data in {'unmatched.bin': bytes(gaps), 'placed.bin': placed,
                       'records.json': encode(evidence),
                       'candidates.json': encode(dict(schema_version=1, windows=rows)),
                       'placed-candidates.json': encode(dict(schema_version=1, windows=[linked, rows[1]]))}.items():
        if sys.argv[1:]:
            (HERE/name).write_bytes(data)
        if not ((HERE/name).read_bytes() == data):
            raise AssertionError()
        print(sha(data), name)


if __name__ == '__main__':
    main()

