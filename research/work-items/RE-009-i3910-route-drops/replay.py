#!/usr/bin/env python3
"""RE-009 #3910. Resolve drops for storage and table cleanup from disjoint ELF evidence."""
from hashlib import sha256
from io import BytesIO
from bisect import bisect_right
from pathlib import Path
import json
import re
import struct
import sys

import capstone as cs
from capstone import x86
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError('run without -O')

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
INPUTS = json.loads((HERE/'inputs.json').read_bytes())
SUBJECTS = {r['start']: r['end'] - r['start'] for r in INPUTS}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(data):
    return sha256(data).hexdigest()


def word(data, i):
    return struct.unpack_from('<i', data, i)[0]


def put(data, i, value):
    struct.pack_into('<i', data, i, value)


def decode(data, pc):
    result = {}
    for i in MD.disasm(data, pc):
        result[i.address] = i
    assert sum(i.size for i in result.values()) == len(data)
    return result


def operands(ins, pc):
    out = {}
    for a, i in ins.items():
        if i.mnemonic in ('call', 'jmp') and i.imm_size == 4:
            if pc <= i.operands[0].imm < pc + sum(t.size for t in ins.values()):
                continue
            offset = i.imm_offset
        elif i.disp_size == 4 and any(x.type == x86.X86_OP_MEM and
                                      x.mem.base == x86.X86_REG_RIP for x in i.operands):
            offset = i.disp_offset
        else:
            continue
        assert offset + 4 == i.size
        out[a-pc+offset] = (i, a+i.size+word(i.bytes, offset))
    return out


def placed(code, pc, fields):
    out = bytearray(code)
    for off, va in fields.items():
        assert code[off:off+4] == bytes(4)
        put(out, off, va-4-(pc+off))
    return bytes(out)


class Withheld:
    """Exclude all 22 complete functions together before prediction."""
    def __init__(self, raw, fill):
        e = ELFFile(BytesIO(raw))
        assert e['e_machine'] == 'EM_X86_64' and e.little_endian
        sections = {s.name: s for s in e.iter_sections()}
        self.segs = [(p['p_vaddr'], p['p_vaddr'] + p['p_filesz'], p['p_offset'] - p['p_vaddr'])
                     for p in e.iter_segments() if p['p_type'] == 'PT_LOAD']
        h = sections['.eh_frame_hdr']
        b = h.data()
        v = h['sh_addr']
        assert b[:4] == bytes.fromhex('011b033b')
        self.hdr = {v+s: v+t for s, t in struct.iter_unpack('<ii', b[12:])}
        assert len(self.hdr) == word(b, 8) == 135313
        self.text_start = sections['.text']['sh_addr']
        self.text_size = sections['.text']['sh_size']
        self.dyn = {}
        symbols = sections['.dynsym']
        for sec in ('.rela.dyn', '.rela.plt'):
            for a, typ, add in struct.iter_unpack('<QQq', sections[sec].data()):
                if typ == 8:
                    self.dyn[a] = add
                elif typ & 0xffffffff in (6, 7):
                    self.dyn[a] = symbols.get_symbol(typ >> 32).name
        self.stubs = {}
        plt = sections['.plt']
        for n, (stub,) in enumerate(struct.iter_unpack('16s', plt.data())):
            if stub[:2] == b'\xff\x25':
                va = plt['sh_addr'] + 16*n
                self.stubs[self.dyn[va+6+word(stub, 2)]] = va


        self.buf = bytearray(raw)
        self.frames = {}
        self.observed = {}
        self.decoded = {}
        for pc, sz in SUBJECTS.items():
            k = self.offset(pc, sz)
            self.buf[k:k+sz] = bytes([fill])*sz
        for pc, f in self.hdr.items():
            if self.text_start <= pc < self.text_start+self.text_size:
                descriptor = self.read(f, 16)
                assert f+8+word(descriptor, 8) == pc
                self.frames[pc] = word(descriptor, 12)
        assert all(self.frames[pc] == sz for pc, sz in SUBJECTS.items())
    def offset(self, a, n):
        pos, = (a+d for lo, hi, d in self.segs if lo <= a and a+n <= hi)
        return pos

    def read(self, a, n):
        off = self.offset(a, n)
        return bytes(self.buf[off:off+n])

    def body(self, pc):
        assert pc not in SUBJECTS
        return self.read(pc, self.frames[pc])

    def instructions(self, pc):
        if pc not in self.decoded:
            self.decoded[pc] = decode(self.body(pc), pc)
        return self.decoded[pc]

    def note(self, i):
        self.observed[i.address] = [i.bytes.hex(), i.mnemonic, i.op_str]

    def at(self, pc, a, *patterns):
        for expected in patterns:
            i = self.instructions(pc)[a]
            assert (i.mnemonic + ' ' + i.op_str).strip() == expected, (hex(a), i.op_str)
            self.note(i)
            a += i.size
        return a

    def ref(self, pc, off, op='call'):
        i, dest = operands(self.instructions(pc), pc)[off]
        assert i.mnemonic == op
        self.note(i)
        return dest


def compiler(row):
    source = row['compiler']
    contents = Path(source['path']).read_bytes()
    if source['encoding'] == 'hex':
        contents = bytes.fromhex(contents.decode())
    n = row['end']-row['start']
    body = contents[source['offset']:source['offset']+n]
    assert len(body) == n and sha(body) == source['body_sha256']
    for off, kind, addend in row['fields']:
        assert kind in (4, 9) and addend == -4 and body[off:off+4] == bytes(4)
    return body


def xrefs(w, targets):
    text = w.read(w.text_start, w.text_size)
    pcs = sorted(w.frames)
    out = {target: [] for target in targets}
    for m in re.finditer(rb'[\xe8\xe9]', text[:-4]):
        i = m.start()
        a = w.text_start+i
        dest = a+5+word(text, i+1)
        if dest in out:
            pc = pcs[bisect_right(pcs, a)-1]
            if a < pc+w.frames[pc]:
                out[dest].append((pc, a))
    return out


def signature(w, pc, offsets=None):
    """Only external functions, never subjects. Return the code and its separate edges."""
    data = bytearray(w.body(pc))
    links = {}
    for off, (ins, dest) in operands(w.instructions(pc), pc).items():
        put(data, off, 0)
        links[off] = dest
        w.note(ins)
    if offsets is not None:
        assert list(links) == list(offsets)
    return bytes(data), links


def nearest(pc, addresses, key=lambda a: a):
    ordered = sorted((abs(key(a)-key(pc)), a) for a in addresses)
    assert len(ordered) == 1 or ordered[0][0] < ordered[1][0]
    return ordered[0][1]


def hxlist(items):
    return list(map(hex, items))


def links_at(pc, record, values):
    keys = [i for i, k, a in record['fields']]
    assert pc == record['start'] and len(keys) == len(values)
    return dict(zip(keys, values))


def candidate_frames(w, record):
    """Independent ET_REL CFI and exception tables. No subject code or displacements."""
    n = len(bytes.fromhex(record['body']))
    cie, fde, lsda = (bytearray.fromhex(record[k]) for k in ('cie', 'fde', 'lsda'))
    adjacent = w.hdr[0x38f9130]
    ci = adjacent+4-word(w.read(adjacent, 8), 4)
    personality = ci+19+word(w.read(ci+19, 4), 0)
    assert w.dyn[personality] == 0x5cad7b0
    put(cie, 19, personality-ci-19)
    assert w.read(ci, len(cie)) == cie
    hits = []
    for pc, size in w.frames.items():
        if size != n:
            continue
        va = w.hdr[pc]
        header = w.read(va, 21)
        if header[16] != 4:
            continue
        table = va+17+word(header, 17)
        put(fde, 4, va+4-ci)
        put(fde, 8, pc-va-8)
        put(fde, 17, table-va-17)
        if w.read(va, len(fde)) == fde and w.read(table, len(lsda)) == lsda:
            hits.append(pc)
    return sorted(hits)


class Families:
    """Use compiler unwind profiles to locate repeated pairs of local cleanup functions."""
    def __init__(self, w, proof):
        data = (HERE/'writer.json').read_bytes()
        assert sha(data) == 'ebe4a88fe43d695ff747ae88439b9b32c6a90444e5574e82444592d402000fcb'
        obj = json.loads(data)
        for row in INPUTS:
            n = str(row['end']-row['start'])
            if n in obj:
                r = obj[n]
                assert compiler(row) == bytes.fromhex(r['body'])
                assert row['fields'] == [f[:3] for f in r['fields']]
        self.w = w
        self.buffers, self.names, slots = [candidate_frames(w, obj[k]) for k in ('103', '79', '370')]
        self.slot, = slots
        assert [len(self.buffers), len(self.names)] == [29, 31]
        self.buf_code, self.name_code, self.slot_code = [
            bytes.fromhex(obj[k]['body']) for k in ('103', '79', '370')]
        proof['writer_cfi_candidates'] = dict(buffer=hxlist(self.buffers), name=hxlist(self.names),
                                               slot=hex(self.slot))

    def by_frame(self, pc):
        return tuple(nearest(pc, items, self.w.hdr.get) for items in (self.buffers, self.names))

    def pair(self, pc, cfi=True):
        pair = tuple(nearest(pc, items) for items in (self.buffers, self.names))
        if cfi:
            assert pair == self.by_frame(pc)
        return pair

    def writers(self, links, proof):
        w = self.w
        parent = 0x38f9130
        bare, common = signature(w, parent)
        assert bare == self.slot_code[:8] + self.slot_code[18:]
        assert list(common) == [o-10 for o, *_ in INPUTS[-1]['fields']]
        assert common[272] == w.stubs['_Unwind_Resume'] and w.dyn[common[110]] == 'close'
        assert [w.dyn[common[x]] for x in (101, 163, 350)] == [0x635de30, 0x1570bf0, 0x1680cab]
        buf = {23: common[80], 43: common[101], 59: common[110], 82: common[101],
               91: common[110], 99: common[272]}
        name = {9: common[163], 36: common[101], 67: common[101], 75: common[272]}
        # All surviving matches to each CFI profile must also agree with its
        # compiled body. Verify every call, including a repeated deallocation.
        known = {}
        for addr in self.buffers:
            if addr not in SUBJECTS:
                known[addr] = w.ref(addr, 23)
                assert placed(self.buf_code, addr, buf | {23: known[addr]}) == w.body(addr)
        for addr in self.names:
            if addr not in SUBJECTS:
                assert placed(self.name_code, addr, name) == w.body(addr)
        assert len(known) == 25 and sorted(known.values()) == list(known.values())
        controls = {}
        by_child = {}
        for pc, size in w.frames.items():
            if size not in (360, 369) or pc in SUBJECTS:
                continue
            code = w.body(pc)
            first, delta = (27, 0) if size == 360 else (46, 9)
            if code[first-1] != 0xe8 or pc+first+4+word(code, first) != common[27]:
                continue
            f = [dest for _, dest in operands(w.instructions(pc), pc).values()]
            assert len(f) == len(common) and f[:3] == list(common.values())[:3]
            # Ordered symbols of the three tested wrapper variants agree.
            exceptions = {80, 284, 336}
            assert all(a == b for (k, a), b in zip(common.items(), f) if k not in exceptions)
            buffer, reg = self.pair(pc)
            assert w.ref(pc, 284+delta) == buffer and w.ref(pc, 336+delta) == reg
            file = w.ref(pc, 80+delta)
            if buffer in known:
                assert known[buffer] == file
            by_child[buffer] = file
            controls[hex(pc)] = hxlist((buffer, reg, file))
        assert len(controls) == 19
        # The slot has one full CFI hit. Its position lies inside a run of
        # disjoint buffer releases which all reach the same BufWriter drop.
        local, registration = self.pair(self.slot)
        before = max(a for a in known if a < local)
        after = min(a for a in known if a > local)
        assert known[before] == known[after] == common[80]
        assert before < parent < local < self.slot < registration < after
        by_child[local] = known[before]
        for addr in self.names:
            if addr in SUBJECTS:
                links[addr] = name
        for addr in self.buffers:
            if addr in SUBJECTS:
                links[addr] = buf | {23: by_child[addr]}
        links[self.slot] = {o+10: dest for o, dest in common.items()}
        links[self.slot].update({90: known[before], 294: local, 346: registration})
        proof['writer_controls'] = controls
        proof['buffer_runs'] = {hex(pc): hex(dest) for pc, dest in known.items()}
        proof['bracket'] = hxlist((before, local, after, known[before]))
        return common

def shape_hits(w, source):
    shape = compiler(source)
    hits = []
    for pc, n in w.frames.items():
        if n != len(shape) or pc in SUBJECTS:
            continue
        b = bytearray(w.body(pc))
        for o, _, _ in source['fields']:
            put(b, o, 0)
        if b == shape:
            hits.append(pc)
    return hits


def exact_copies(w, shape, fields):
    return [pc for pc, size in w.frames.items() if size == len(shape)
            and pc not in SUBJECTS and placed(shape, pc, fields) == w.body(pc)]


def loaded(w, families, common, links, proof):
    owner, early = 0x38c2690, 0x3d0c700
    w.at(owner, 0x38c29c1, 'lea rdi, [rsp + 0x930]', 'call 0x38f85e0')
    w.at(owner, 0x38c29da, 'lea rdi, [rsp + 0x2c68]', 'call 0x38ec5b0')
    w.at(owner, 0x38c29ef, 'lea rdi, [rsp + 0x45a0]', 'call 0x38ec870')
    w.at(early, early+11, 'mov rbx, rdi', 'call 0x3cf05f0', 'lea rdi, [rbx + 0x908]',
         'call 0x3cf0290', 'lea rdi, [rbx + 0x1210]', 'call 0x3cf2520',
         'mov rax, qword ptr [rbx + 0x1b18]', 'lock dec qword ptr [rax]')
    group, contract, account, hub = [w.ref(owner, o) for o in (0x33a, 0x353, 0x368, 0x39c)]
    assert w.ref(early, 0x41) == w.ref(early, 0x302) == hub
    assert w.dyn[hub] == 0x457c3f0
    # The owner's partially built pair supplies body and common references.
    shape, base = signature(w, account)
    assert len(shape) == 153 and base[24] == common[101] and base[44] == 0x64e20f0
    assert w.dyn[base[44]] == 0x1697b60 and base[60] == base[112] == 0x38f9130
    assert [base[143], base[149]] == [common[272], common[350]]
    wrappers = []
    rows = []
    for i, (off, init, selector) in enumerate(((0x1bb, 0x1d8, 0x38c2842),
                                               (0x1ed, 0x20a, 0x38c2874),
                                               (0x21f, 0x239, 0x38c28a6))):
        w.at(owner, selector, f'mov esi, {26+i:#x}', 'mov rdx, r13')
        router, constructor = w.ref(owner, off), w.ref(owner, init)
        drop = w.ref(constructor, 0x2ce)
        assert drop == w.ref(early, 15+12*i) == INPUTS[4+i]['start']
        assert families.pair(drop) == families.pair(families.slot) == families.pair(early)
        tree = w.ref(router, 0x40e)
        assert w.ref(router, 0x416) == common[272] and w.ref(router, 0x41c) == common[350]
        assert word(w.body(tree), 92) == 10+11*(36, 48, 72)[i]
        wrapper, = exact_copies(w, shape, base | {85: tree, 135: tree})
        assert families.pair(wrapper) == families.pair(group) == families.pair(owner)
        wrappers.append(wrapper)
        links[drop] = links_at(drop, INPUTS[4+i], (base[24], base[44], families.slot,
                                                   tree, families.slot, tree, base[143], base[149]))
        rows.append(hxlist((router, constructor, drop, tree, wrapper)))
    assert wrappers[:2] == [account, contract]
    values = [*wrappers, hub, *wrappers[1:], hub, common[272], common[350]]
    links[group] = links_at(group, INPUTS[3], values)
    sibling, = shape_hits(w, INPUTS[3])
    _, controls = signature(w, sibling)
    assert [controls[k] for k in (68, 142, 150, 156)] == [hub, hub, common[272], common[350]]
    assert controls[20] == controls[101] and controls[32] == controls[113]
    for i, k in enumerate((8, 20, 32)):
        other, edges = signature(w, controls[k])
        assert other == shape and word(w.body(edges[85]), 92) == 10+11*(36, 48, 72)[i]
        assert edges[85] == edges[135] and edges[44] == base[44]
    proof['loaded'] = dict(other_group=hex(sibling), router_constructor_route_tree_loaded=rows)
    return base[44], hub


def hub_maps(w, families, common, db, hub, links, proof):
    owner = 0x38b3ad0
    w.at(owner, 0x38b3ae1, 'mov rbx, rdi')
    w.at(owner, 0x38b3da9, 'mov rdi, rbx', 'call 0x38fe5f0')
    w.at(owner, 0x38b3f76, 'mov rdi, rbx', 'call 0x38fe5f0')
    w.at(owner, 0x38b3d31, 'movups xmm0, xmmword ptr [rsp + 8]',
         'movups xmmword ptr [rsp + 0x48], xmm0', 'mov qword ptr [rsp + 0x20], 1',
         'mov qword ptr [rsp + 0x28], 1')
    w.at(owner, 0x38b3eec, 'lea rdi, [rsp + 8]', 'call 0x38eee10')
    w.at(owner, 0x38b3f2a, 'lea rdi, [rsp + 0x20]', 'call 0x38ea850')
    home, inner, db_map = [w.ref(owner, off) for off in (0x2dd, 0x460, 0x422)]
    w.at(w.dyn[hub], 0x457c40c, 'lea rdi, [rbx + 0x28]', 'call 0x392e540')
    retained = w.ref(w.dyn[hub], 33)
    # The database slow release decrements its directory Arc. The constructor
    # keeps these ownership levels separate, even though both maps have a
    # pointer-wide value and the same iterator implementation.
    directory = w.ref(w.dyn[db], 0x95)
    assert directory == w.ref(w.dyn[db], 0x164) and w.dyn[directory] == 0x1697d00
    assert w.ref(w.dyn[directory], 0x34) == common[163]
    peers = shape_hits(w, INPUTS[7])
    controls = {}
    for pc in peers:
        _, f = signature(w, pc)
        assert f[98] == f[135] and f[204] == common[272] and f[210] == common[350]
        if f[196] not in SUBJECTS:
            # Check the iterator guard independently on every disjoint pair.
            assert placed(compiler(INPUTS[2]), f[196], {21: f[98], 38: f[114], 71: f[98]}) == w.body(f[196])
        controls[hex(pc)] = hxlist((f[98], f[114], f[196]))
    local = {w.ref(pc, 114, 'mov'): pc for pc in peers if families.pair(pc) == families.pair(owner)}
    assert local[db] == db_map and set(local) == {db, directory}
    iterator = w.ref(db_map, 98)
    assert w.ref(local[directory], 98) == iterator
    for pc, kind, row in ((home, directory, INPUTS[0]), (inner, db, INPUTS[1])):
        guard = w.ref(local[kind], 196)
        assert families.pair(pc) == families.pair(owner)
        links[pc] = links_at(pc, row, (common[101], iterator, kind, iterator,
                                      guard, common[272], common[350]))
        if kind == directory:
            assert guard == INPUTS[2]['start']
            links[guard] = {21: iterator, 38: directory, 71: iterator}
    assert families.pair(retained) == families.pair(db_map)
    links[retained] = signature(w, db_map)[1]
    proof['maps'] = dict(iterator_arc_guard=controls, db_map=hex(db_map),
                         directory_map=hex(local[directory]), shared_iterator=hex(iterator))

def table_candidates(w, common, db):
    source = (ITEMS/'RE-009-i3910-shard-placement/compiler.json').read_bytes()
    assert sha(source) == '5e8a626e5bd8bf0a7f86dfd2d17b92ddcff541689520fc013740872a89d33c2e'
    table = json.loads(source)['drop_table']
    assert [f[:3] for f in table['fields']] == [[20, 9, -4], [44, 9, -4]]
    tables = exact_copies(w, bytes.fromhex(table['body']), {20: common[101], 44: db})
    assert len(tables) == 8
    return tables


def row_candidates(w):
    store, = shape_hits(w, INPUTS[19])
    assert store == w.ref(0x5828a30, 0x48a) == w.ref(0x5828a30, 0x539)
    _, fields = signature(w, store)
    assert fields[41] == fields[557]
    # The first 392 bytes end at a complete instruction before the first
    # local cleanup call. Include all lengths with that exact linked prefix.
    prefix, f = signature(w, fields[41])
    assert w.instructions(fields[41])[fields[41]+392].mnemonic == 'call'
    shared = {o: t for o, t in f.items() if o < 392}
    blocks = [a for a, n in w.frames.items() if n >= 392 and a not in SUBJECTS
              and w.read(a, 16) == prefix[:16]
              and w.read(a, 392) == placed(prefix[:392], a, shared)]
    groups = {41: blocks}
    for o in (569, 581, 596):
        groups[o] = exact_copies(w, *signature(w, fields[o]))
    assert [len(v) for v in groups.values()] == [7, 3, 4, 4]
    return store, fields, groups


def check_sites(w, targets):
    hits = xrefs(w, targets)
    for t, sites in hits.items():
        for owner, address in sites:
            i = w.instructions(owner)[address]
            assert i.mnemonic in ('call', 'jmp') and i.operands[0].imm == t
            w.note(i)
    return hits


def triples(w, families, common, db, links, proof, tables, hits):
    # All 36 disjoint sites predict their matching private Table release.
    # The 50-byte leaf has a different CIE, so compare its code position
    # only. Test both orders on the triple and report caller disagreements.
    counts = {}
    for leaf in tables:
        counts[hex(leaf)] = len(hits[leaf])
        for pc, _ in hits[leaf]:
            assert families.pair(leaf, False) == families.pair(pc, False)
            assert leaf == nearest(pc, tables)
    assert sum(counts.values()) == 36
    proof['single_table_disjoint_sites'] = counts
    proof['triple_families'] = {}
    total = 0
    for row in INPUTS[14:19]:
        pc = row['start']
        family = families.pair(pc)
        leaf, = [t for t in tables if families.pair(t, False) == family]
        assert leaf == nearest(pc, tables) and hits[pc]
        for owner, _ in hits[pc]:
            assert families.pair(owner, False) == family
        frame_sites = [a for owner, a in hits[pc] if families.by_frame(owner) != family]
        assert len(frame_sites) < len(hits[pc])
        total += len(hits[pc])
        proof['triple_families'][hex(pc)] = dict(pair=hxlist(family), leaf=hex(leaf),
                                                disjoint_sites=len(hits[pc]),
                                                caller_frame_disagreements=hxlist(frame_sites))
        links[pc] = links_at(pc, row, [common[101], db]*3 + [leaf, leaf, common[272], common[350]])
    assert total == 78
    assert sum(len(v['caller_frame_disagreements']) for v in proof['triple_families'].values()) == 39
    owner = 0x5a8d150
    assert w.ref(owner, 0x105) == w.ref(owner, 0x10e) == links[w.ref(owner, 0x11b)][160]
    assert [w.ref(owner, i) for i in (0x36, 0x4a, 0x5f, 0x73, 0x88, 0x9c)] == [common[101], db]*3
    orphan, = [t for t in tables if not hits[t]]
    assert orphan == links[w.ref(0x2deeea0, 0x2a)][160]


def callback(w, families, common, links, proof, row_data, hits):
    owner = 0x51fc3e0
    pc = w.ref(owner, 0x1c4)
    assert pc == w.ref(owner, 0x1dc) == INPUTS[19]['start']
    assert w.ref(owner, 0x41) == 0x5b57860
    store, fields, groups = row_data
    family, other = families.pair(pc), families.pair(store)
    assert family == families.pair(owner) and other == families.pair(0x5828a30)
    selected = {}
    exceptions = []
    checked = 0
    candidates = {}
    for o, members in groups.items():
        assert [t for t in members if families.pair(t) == other] == [fields[o]]
        # One candidate whose incoming direct references disappear with the
        # subjects hidden. Require an independent owner and frame match too.
        child, = [t for t in members if not hits[t]]
        assert child not in w.dyn.values()
        assert [t for t in members if families.pair(t) == family] == [child]
        selected[o] = child
        candidates[str(o)] = {hex(t): len(hits[t]) for t in members}
        for t in members:
            for caller, site in hits[t]:
                checked += 1
                if nearest(caller, members) != t:
                    exceptions.append(hxlist((caller, site, t, nearest(caller, members))))
    # Nearest address alone fails on other owners, so it is not the rule.
    assert checked == 91 and len(exceptions) == 6
    selected[557] = selected[41]
    assert w.ref(selected[569], 8) == fields[56] and w.ref(selected[581], 8) == fields[102]
    tail = w.ref(selected[41], 393)
    shape, common_tail = signature(w, w.ref(fields[41], 393))
    assert len(shape) == 208 and placed(shape, tail, common_tail) == w.body(tail)
    assert families.pair(tail) == family
    # The archive specialization calls a separate optional 48-byte-vector
    # release after the 208-byte drop. The callback inlines this deallocation.
    extra = w.ref(fields[41], 405)
    assert w.frames[extra] == 34 and w.ref(extra, 29, 'jmp') == common[101]
    w.at(extra, extra+17, 'shl rax, 4', 'lea rsi, [rax + rax*2]', 'xor edx, edx')
    w.at(selected[41], selected[41]+410, 'shl rax, 4', 'lea rsi, [rax + rax*2]', 'xor edx, edx')
    assert w.ref(selected[41], 422) == common[101]
    links[pc] = fields | selected
    proof['callback'] = dict(store=hex(store), pair=hxlist(family), archive_pair=hxlist(other),
                             disjoint_site_counts=candidates, site_total=checked,
                             rejected_nearest_cases=exceptions, block_prefix=392,
                             local_tail=hex(tail), archive_extra_drop=hex(extra))


def predict(w):
    proof, links = {}, {}
    families = Families(w, proof)
    common = families.writers(links, proof)
    db, hub = loaded(w, families, common, links, proof)
    hub_maps(w, families, common, db, hub, links, proof)
    tables = table_candidates(w, common, db)
    row_data = row_candidates(w)
    targets = tables + [r['start'] for r in INPUTS[14:19]]
    targets += [t for members in row_data[2].values() for t in members]
    hits = check_sites(w, targets)
    triples(w, families, common, db, links, proof, tables, hits)
    callback(w, families, common, links, proof, row_data, hits)
    assert links.keys() == SUBJECTS.keys()
    bodies = {}
    for row in INPUTS:
        pc = row['start']
        source = compiler(row)
        assert sorted(links[pc]) == [o for o, _, _ in row['fields']]
        code = placed(source, pc, links[pc])
        edges = operands(decode(code, pc), pc)
        assert {o: v for o, (_, v) in edges.items()} == links[pc]
        for off, kind, _ in row['fields']:
            ins, dest = edges[off]
            assert (kind == 9) == (ins.disp_size == 4)
            assert (dest in w.dyn) if kind == 9 else (dest in w.frames or dest == w.stubs['_Unwind_Resume'])
        bodies[pc] = code
    proof['disjoint_instructions'] = {hex(a): v for a, v in sorted(w.observed.items())}
    return bodies, links, proof

def negative_controls(w, bodies, links):
    """Check plausible substitutions that a relocation-only verdict would admit."""
    altered = {}
    for pc, other in ((0x38fe5f0, 0x38ea850), (0x3cf05f0, 0x3cf0290),
                      (0x3cf2520, 0x3cf05f0), (0x29e4c10, 0x2a9ef00),
                      (0x2ddf700, 0x5a42a90), (0x3cef1c0, 0x4763620),
                      (0x38eb5c0, 0x5b0b790)):
        altered[pc] = dict(zip(links[pc], links[other].values()))
    for pc, disjoint in ((0x51c4ee0, 0x57e3180), (0x38f85e0, 0x51c3190), (0x392e540, 0x3932230)):
        altered[pc] = signature(w, disjoint)[1]
    rejected = {}
    for pc, fields in altered.items():
        row, = [r for r in INPUTS if r['start'] == pc]
        assert fields.keys() == links[pc].keys()
        wrong = placed(compiler(row), pc, fields)
        bad = differences(wrong, bodies[pc])
        assert bad and set(bad) <= {i+j for i in links[pc] for j in range(4)}
        rejected[hex(pc)] = bad
    return rejected


def corrupt_evidence(w):
    # Each trial changes a disjoint prediction input. No access to reference
    # bytes or target hashes is needed to reject an inconsistent owner.
    tests = [(0x38f9130, 284, 0x5b0b790), (0x3d4d000, 0x40e, 0x3934540),
             (0x3932230, 114, 0x64e20f0), (0x5a8d150, 0x105, 0x2ac5080)]
    rejects = []
    for pc, off, wrong in tests:
        assert pc not in SUBJECTS
        pos = w.offset(pc+off, 4)
        original = word(w.buf, pos)
        put(w.buf, pos, wrong-pc-off-4)
        w.decoded.clear()
        w.observed.clear()
        try:
            predict(w)
        except AssertionError:
            rejects.append(hxlist((pc, off, wrong)))
        else:
            raise AssertionError('altered witness accepted')
        finally:
            put(w.buf, pos, original)
    return rejects


def differences(a, b):
    assert len(a) == len(b)
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def compare(raw, w, prediction, false_links, altered_witnesses):
    """First use of any selected code bytes, after both predictions."""
    bodies, links, proof = prediction
    _, fdes = eh_frame_records(raw)
    actual = {f['start']: f for f in fdes if f['start'] in SUBJECTS}
    previous = (HERE/'prior.json').read_bytes()
    assert sha(previous) == 'ce6a0f4e4620d725a997d8098dfd9f996427c1abbf9e7c307af98aa508d53f3a'
    records, data = [], bytearray()
    for row, old in zip(INPUTS, json.loads(previous), strict=True):
        pc = row['start']
        assert old['start'] == pc and actual[pc]['end'] == row['end'] and actual[pc]['fde'] == w.hdr[pc]
        code, fields, source = bodies[pc], links[pc], compiler(row)
        start = w.offset(pc, len(code))
        target = raw[start:start+len(code)]
        assert code == target
        prior = placed(source, pc, {i: fields[i] for i in old['filled']})
        assert sha(prior) == old['body_sha256']
        mask = {o+i for o in fields for i in range(4)}
        unplaced, prior_diff = differences(source, target), differences(prior, target)
        assert set(unplaced) <= mask and prior_diff and set(prior_diff) <= set(unplaced)
        for i in range(len(code)):
            bad = bytearray(target)
            bad[i] ^= 1
            assert differences(code, bad) == [i]
        bindings = []
        for o, kind, addend in row['fields']:
            dest = fields[o]
            shifted = placed(source, pc, fields | {o: dest+1})
            assert shifted != target and set(differences(shifted, target)) <= mask
            resolved = w.dyn.get(dest)
            bindings.append(dict(offset=o, type=kind, addend=addend, destination=hex(dest),
                                 via=hex(resolved) if isinstance(resolved, int) else resolved,
                                 rel32=code[o:o+4].hex()))
        records.append(dict(id=row['id'], start=pc, end=row['end'], source_offset=len(data),
                            fde=hex(w.hdr[pc]), bindings=bindings, target_hex=target.hex(),
                            placed_sha256=sha(code), raw_equal_bytes=len(code),
                            initial_mismatches=unplaced, prior_mismatches=prior_diff,
                            outside_fields=len(code)-len(mask), final_mask=0))
        data.extend(code)
    totals = dict(windows=len(records), raw_equal=len(data), prior_raw_equal=len(data)-sum(
        len(r['prior_mismatches']) for r in records), fields=sum(len(x) for x in links.values()),
        prior_fields=sum(len(p['filled']) for p in json.loads(previous)))
    assert totals == dict(windows=22, raw_equal=3996, prior_raw_equal=3561, fields=185, prior_fields=65)
    report = dict(node115_sha256=SHA, totals=totals, withheld_fill_bytes=[0, 204], records=records,
                  proof=proof, negative_controls=dict(byte_flips=len(data), shifted_fields=totals['fields'],
                                                       false_links=false_links, corrupt_witnesses=altered_witnesses))
    return bytes(data), (json.dumps(report, sort_keys=True, indent=2)+'\n').encode()


def main():
    if sys.argv[1:] not in ([], ['--write']):
        raise SystemExit('usage: python3 -B replay.py [--write]')
    assert sha((HERE/'inputs.json').read_bytes()) == 'fe671e326203baa495af3ee4ecc7c7340ee4d11585cd5b72be15e35382e3098b'
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    assert sha(raw) == SHA
    w = Withheld(raw, 0)
    prediction = predict(w)
    assert prediction == predict(Withheld(raw, 0xcc))
    false = negative_controls(w, *prediction[:2])
    bad_inputs = corrupt_evidence(w)
    data, report = compare(raw, w, prediction, false, bad_inputs)
    print('static node115', sha(raw))
    print('all 22 FDEs withheld simultaneously, zero and 0xcc predictions identical')
    for name, value in [('placed.bin', data), ('comparison.json', report)]:
        path = HERE/name
        if sys.argv[1:]:
            path.write_bytes(value)
        assert value == path.read_bytes()
        print(name, len(value), sha(value))
    print('22 complete FDEs, 3996 raw equal, formerly 3561, 185/185 fields, formerly 65')
    print('19 writer pairs and 36 table helper sites predicted')
    print('39 caller frame exceptions and 6 non-nearest block body sites retained')
    print('3996 byte flips, 185 shifted fields,', len(false), 'wrong helper sets and',
          len(bad_inputs), 'corrupt witnesses rejected')


if __name__ == '__main__':
    main()
