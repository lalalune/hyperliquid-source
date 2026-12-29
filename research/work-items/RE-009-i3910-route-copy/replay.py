#!/usr/bin/env python3
"""RE-009 #3910. Infer the loaded storage table release from disjoint ELF evidence."""
from hashlib import sha256
from io import BytesIO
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
START = 0x2ddea30
ORIGINAL = 0x5b0d4b0
PARENT = 0x2df9560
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
    """Exclude the target, its old source and the target unwind records before prediction."""
    def __init__(self, raw, candidate, fill):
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

        # Physical frame neighbors straddle the selected record even though
        # nearby .text sections without this CIE occur in between.
        self.frame = self.hdr[START]
        self.previous = max(f for f in self.hdr.values() if f < self.frame)
        self.following = min(f for f in self.hdr.values() if f > self.frame)
        self.buf = bytearray(raw)
        prev = self.read(self.previous, 21)
        assert self.previous+4+word(prev, 0) == self.frame and prev[16] == 4
        self.cie = self.previous+4-word(prev, 4)
        prev_lsda = self.previous+17+word(prev, 17)
        tag = self.read(prev_lsda, 4)
        assert tag[:2] == b'\xff\x9b' and tag[2] < 128 and tag[3] == 1
        self.lsda = prev_lsda + 3 + tag[2] + 4
        assert self.lsda % 4 == 0
        nxt = self.read(self.following, 21)
        assert nxt[16] == 4 and self.following+17+word(nxt, 17) == self.lsda+len(bytes.fromhex(candidate['lsda']))
        self.holes = [(START, 153), (ORIGINAL, 153), (self.frame, self.following-self.frame),
                      (self.lsda, len(bytes.fromhex(candidate['lsda'])))]
        for a, n in self.holes:
            k = self.offset(a, n)
            self.buf[k:k+n] = bytes([fill])*n
        self.observed = {}
        self.decoded = {}
        self.frames = {}
        for pc, f in self.hdr.items():
            if pc not in (START, ORIGINAL) and self.text_start <= pc < self.text_start+self.text_size:
                descriptor = self.read(f, 16)
                assert f+8+word(descriptor, 8) == pc
                self.frames[pc] = word(descriptor, 12)

    def offset(self, a, n):
        pos, = (a+d for lo, hi, d in self.segs if lo <= a and a+n <= hi)
        return pos

    def read(self, a, n):
        off = self.offset(a, n)
        return bytes(self.buf[off:off+n])

    def body(self, pc):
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


def loader(w):
    a = 0x38c2690
    w.at(a, 0x38c28a6, 'mov esi, 0x1c', 'mov rdx, r13', 'call 0x3d4d000',
         'lea rdi, [rsp + 0x28]', 'lea rsi, [rsp + 0x930]', 'lea rdx, [rsp + 0x2450]',
         'call 0x3c28210', 'lea r13, [rsp + 0x930]')
    table = w.ref(0x3d4d000, 0xdc, 'lea')
    prefixes = [w.read(w.dyn[table+8*k], 2).decode() for k in (26, 27, 28)]
    assert prefixes == ['Ea', 'Ec', 'Es']
    w.at(0x3c28210, 0x3c28257, 'mov edx, 0xf8', 'mov rdi, rbx', 'mov rsi, r14',
         'call r12', 'lea rdi, [rbx + 0xf8]', 'mov edx, 0x810', 'mov rsi, r15', 'call r12')
    assert w.dyn[w.ref(0x3c28210, 0x40, 'mov')] == 'memcpy'
    assert w.dyn[w.ref(a, 0x250, 'mov')] == 'memcpy'
    w.at(a, 0x38c28e4, 'mov edx, 0x908', 'mov rdi, r13', 'call r14',
         'lea rdi, [rsp + 0x1238]', 'lea rsi, [rsp + 0x2c68]', 'mov edx, 0x908', 'call r14',
         'lea rdi, [rsp + 0x1b40]', 'lea rsi, [rsp + 0x28]', 'mov edx, 0x908', 'call r14',
         'mov qword ptr [rsp + 0x2448], rbx')
    w.at(a, 0x38c29c1, 'lea rdi, [rsp + 0x930]', 'call 0x38f85e0')
    assert 0x1b40-0x930 == 2*(0xf8+0x810) == 0x1210 and 0x2448-0x930 == 0x1b18
    assert w.ref(0x38f85e0, 0x44, 'jmp') == w.ref(PARENT, 0x84) == w.ref(PARENT, 0x3f2)
    assert w.dyn[w.ref(PARENT, 0x84)] == 0x457c3f0
    w.at(PARENT, 0x2df95ce, 'mov rax, qword ptr [rbx + 0x1b18]', 'lock dec qword ptr [rax]')
    return dict(table=hex(table), prefixes=prefixes, third_route_offset=0x1210)


def frame_bytes(w, candidate):
    cie, fde, lsda = [bytearray.fromhex(candidate[k]) for k in ('cie', 'fde', 'lsda')]
    assert len(fde) == w.following-w.frame and word(fde, 12) == 153
    # The neighboring FDE uses the same already-linked personality slot.
    ptr = w.cie+19
    personality = ptr + word(w.read(ptr, 4), 0)
    assert w.dyn[personality] == 0x5cad7b0
    put(cie, 19, personality-ptr)
    assert w.read(w.cie, len(cie)) == cie
    put(fde, 4, w.frame+4-w.cie)
    put(fde, 8, START-w.frame-8)
    put(fde, 17, w.lsda-w.frame-17)
    return [(w.cie, bytes(cie)), (w.frame, bytes(fde)), (w.lsda, bytes(lsda))]


ROLES = ('_rjem_sdallocx', 'drop_slow', 'DailyLiner', 'BTreeMap', '_Unwind_Resume',
         'panic_in_cleanup')
SLOTS = (24, 44, 60, 85, 112, 135, 143, 149)
ROUTE_OPS = ('call', 'call', 'call', 'jmp', 'call', 'call', 'call', 'call')
TREE_OPS = {51: 'mov', 694: 'mov', 785: 'jmp', 828: 'call', 835: 'lea', 841: 'call'}


def symbols(candidate, n):
    assert f'..loaded..Loaded$LT${n}_usize' in candidate['symbol']
    fields = candidate['fields']
    assert [(i, k, a, g) for i, k, a, _, g in fields] == list(zip(
        SLOTS, (9, 9, 4, 4, 4, 4, 4, 9), [-4] * 8, (0, 1, 2, 3, 2, 3, 4, 5)))
    assert all(ROLES[g] in name for _, _, _, name, g in fields)
    code = bytes.fromhex(candidate['body'])
    assert len(code) == 153 and all(code[o:o+4] == bytes(4) for o in SLOTS)
    tree = candidate['tree']
    assert [(i, k, a) for i, k, a, _, _ in tree['fields']] == [
        (o, 2 if o == 835 else 9, -4) for o in TREE_OPS]
    return code


def xrefs(w):
    # Unaligned raw scan is a superset of direct near call and jump sites.
    text = w.read(w.text_start, w.text_size)
    hits = {START: [], PARENT: []}
    for match in re.finditer(rb'[\xe8\xe9]', text[:-4]):
        pos = match.start()
        pc = w.text_start + pos
        dest = pc + 5 + word(text, pos+1)
        if dest in hits:
            hits[dest].append(pc)
    assert hits == {START: [0x2df95c9, 0x2df9937], PARENT: [0x2e03287, 0x2e03a2e]}
    assert not any(x in hits for x in w.dyn.values())
    for pc in hits[PARENT]:
        w.at(0x2e02d90, pc-7, 'lea rdi, [rbp + 0x1108]', 'call 0x2df9560')
    for pc in hits[START]:
        w.at(PARENT, pc-7, 'lea rdi, [rbx + 0x1210]', 'call 0x2ddea30',
             'mov rax, qword ptr [rbx + 0x1b18]', 'lock dec qword ptr [rax]')
    return {hex(k): list(map(hex, v)) for k, v in hits.items()}


def loaded_trees(w):
    # Determine the three strides before considering which linked copy to use.
    a = 0x38c2690
    w.at(a, 0x38c2842, 'mov esi, 0x1a', 'mov rdx, r13', 'call 0x3d4cbe0',
         'lea rdi, [rsp + 0x45a0]', 'lea rsi, [rsp + 0x930]', 'lea rdx, [rsp + 0x3570]',
         'call 0x3c27f30', 'lea rdi, [rsp + 0x930]', 'mov esi, 0x1b',
         'mov rdx, r13', 'call 0x3d4c7c0', 'lea rdi, [rsp + 0x2c68]',
         'lea rsi, [rsp + 0x930]', 'lea rdx, [rsp + 0x3d88]', 'call 0x3c284f0',
         'lea rdi, [rsp + 0x930]')
    w.at(a, 0x38c28d5, 'lea rsi, [rsp + 0x45a0]')
    w.at(a, 0x38c2932, 'lea rsi, [rsp + 0x930]', 'mov edx, 0x1b20',
         'mov rbx, qword ptr [rsp + 0x18]', 'mov rdi, rbx')
    assert w.dyn[w.ref(a, 0x2b9)] == 'memcpy'
    cleanup = 0x38f85e0
    w.at(cleanup, 0x38f85e7, 'call 0x38ec870', 'lea rdi, [rbx + 0x908]',
         'call 0x38ec5b0', 'lea rdi, [rbx + 0x1210]', 'call 0x38ecfe0',
         'mov rax, qword ptr [rbx + 0x1b18]')
    result = []
    for router, off in zip((0x3d4cbe0, 0x3d4c7c0, 0x3d4d000), (8, 20, 32)):
        wrapper = w.ref(cleanup, off)
        tree = w.ref(router, 0x40e)
        assert tree == w.ref(wrapper, 85, 'jmp') == w.ref(wrapper, 135)
        result.append(tree)
    return result


def width(blob):
    # Capacity eleven in these monomorphizations, u16 len at header +10.
    stride, rem = divmod(word(blob, 92)-10, 11)
    assert rem == 0 and word(blob, 44) == (12+11*stride+7) & ~7
    return stride


def resolve_tree(w, peers, observed, dealloc):
    # The first two groups supply the common linked operands, including
    # their *specific* panic Location rather than one with identical contents.
    tree_fields = [{k: w.ref(pc, k, op) for k, op in TREE_OPS.items()} for pc in peers]
    fields, other = tree_fields
    assert fields == other and all(fields[k] == dealloc for k in (51, 694, 785, 828))
    loc = fields[835]
    src_sz, line, col = struct.unpack('<QII', w.read(loc+8, 16))
    path = w.read(w.dyn[loc], src_sz).decode()
    assert path.endswith('/library/alloc/src/collections/btree/navigate.rs') and (line, col) == (600, 48)
    strides = [width(w.body(pc)) for pc in observed]
    assert strides[:2] == [width(w.body(pc)) for pc in peers]
    assert strides == [36, 48, 72]
    data = bytes.fromhex((ITEMS/'RE-009-node115-pending-tree-release/rebuilt.hex').read_text(encoding="utf-8"))
    assert sha(data) == '32ff32bcb5d432d8b84b3288d79d941f97b2edffb17e7bf707eb00a3d93d769e'
    assert len(data) == 5*849
    chunks = {width(b): (n, b) for n in range(0, len(data), 849) for b in [data[n:n+849]]}
    assert sorted(chunks) == [32, 36, 48, 72] and data[:849] == data[3*849:4*849]
    for pc in peers:
        assert placed(chunks[width(w.body(pc))][1], pc, fields) == w.body(pc)
    n, tree = chunks[strides[2]]
    # Competing specializations share the opcode shape. Never use a
    # candidate's own pointers to resolve the raw comparison.
    candidates = [pc for pc, size in w.frames.items() if size == len(tree)]
    exact = [pc for pc in candidates if placed(tree, pc, fields) == w.body(pc)]
    winner, = exact
    alternatives = {}
    for pc in candidates:
        raw = bytearray(w.body(pc))
        for o in fields:
            put(raw, o, 0)
        if raw == tree:
            alternatives[hex(pc)] = hex(w.ref(pc, 835, 'lea'))
    assert len(candidates) == 84 and len(alternatives) == 3
    assert winner != observed[2] and alternatives[hex(winner)] == hex(loc)
    return winner, fields, dict(strides=strides, loader_tree_drops=list(map(hex, observed)),
                                linked_peers=list(map(hex, peers)), pending_probe_offset=n,
                                probe_sha256=sha(tree), candidates=len(candidates), chosen=hex(winner),
                                opcode_peers_to_location=alternatives,
                                operands={str(i): hex(a) for i, a in fields.items()},
                                location=[path, line, col])


def bind(w, compiler):
    body = {n: symbols(compiler[str(n)], n) for n in (5, 8, 14)}
    assert len(set(body.values())) == 1
    refs = xrefs(w)
    profile = loader(w)
    loaded = loaded_trees(w)
    w.at(PARENT, 0x2df956b, 'mov rbx, rdi', 'mov rsi, qword ptr [rdi + 0x20]',
         'test rsi, rsi', 'je 0x2df9583', 'mov rdi, qword ptr [rbx + 0x28]', 'xor edx, edx')
    w.at(PARENT, 0x2df9583, 'mov rax, qword ptr [rbx + 0x38]', 'lock dec qword ptr [rax]',
         'jne 0x2df9597', 'lea rdi, [rbx + 0x38]')
    w.at(PARENT, 0x2df9597, 'cmp qword ptr [rbx + 0x48], 0', 'js 0x2df95a7',
         'lea rdi, [rbx + 0x48]', 'call 0x2df9c40', 'cmp qword ptr [rbx], 0',
         'je 0x2df95b6', 'lea rdi, [rbx + 8]', 'call 0x246e590',
         'lea rdi, [rbx + 0x908]', 'call 0x2ddc850')
    w.at(PARENT, 0x2df98ac, 'lea rdi, [rbx + 0x908]', 'call 0x2ddc850', 'jmp 0x2df9930')
    dealloc, arc, writer, account, sibling, resume, panic = [
        w.ref(PARENT, o) for o in (0x1f, 0x33, 0x43, 0x52, 0x5e, 0x38a, 0x35c)]
    assert [writer, account, sibling, resume, panic] == [
        w.ref(PARENT, o) for o in (0x32f, 0x348, 0x354, 0x491, 0x3c4)]
    assert resume == w.stubs['_Unwind_Resume']
    assert [w.dyn[a] for a in (dealloc, arc, panic)] == [0x635de30, 0x1697b60, 0x1680cab]
    contract = w.ref(sibling, 85, 'jmp')
    storage, tree_fields, report = resolve_tree(w, (account, contract), loaded, dealloc)

    def fields(writer_drop, tree_drop):
        return dict(zip(SLOTS, (dealloc, arc, writer_drop, tree_drop, writer_drop, tree_drop, resume, panic)))

    assert placed(body[8], sibling, fields(writer, contract)) == w.body(sibling)
    actual = {off: w.ref(sibling, off, role) for off, role in zip(SLOTS, ROUTE_OPS)}
    assert actual == fields(writer, contract)
    links = fields(writer, storage)
    code = placed(body[14], START, links)
    decoded = operands(decode(code, START), START)
    assert {i: (op.mnemonic, target) for i, (op, target) in decoded.items()} == {
        o: (op, links[o]) for o, op in zip(SLOTS, ROUTE_OPS)}
    records = frame_bytes(w, compiler['14'])
    result = dict(xrefs=refs, loader=profile, tree=report, parent=hex(PARENT), sibling=hex(sibling),
                  body_sha256=sha(body[14]), bindings=[
                      dict(offset=o, kind=k, addend=a, symbol=ROLES[group],
                           destination=hex(links[o]), rel32=code[o:o+4].hex(),
                           indirect=hex(w.dyn[links[o]]) if k == 9 else None)
                      for o, k, a, _, group in compiler['14']['fields']])
    # Check other parent copies only after prediction. The reported parent
    # and its siblings provide all binding inputs.
    result['other_groups'] = []
    for pc in (0x29ed6a0, 0x2ab4180, 0x2c99a40, 0x56359d0, 0x5a4cad0):
        d = {465: 4, 1290: 0}[w.frames[pc]]
        writer2, first, c, s = [w.ref(pc, i-d) for i in (0x43, 0x52, 0x5e, 0x6a)]
        trees = [first, w.ref(c, 85, 'jmp'), w.ref(s, 85, 'jmp')]
        assert (trees == [account, contract, storage]) == (pc < 0x3000000)
        assert [width(w.body(t)) for t in trees] == report['strides']
        for offset, peer, t, n in ((0x908, c, trees[1], 8), (0x1210, s, trees[2], 14)):
            w.at(pc, pc+(0x56 if n == 8 else 0x62)-d, f'lea rdi, [rbx + {offset:#x}]')
            assert placed(body[n], peer, fields(writer2, t)) == w.body(peer)
        result['other_groups'].append(dict(parent=hex(pc), writer=hex(writer2),
                                           trees=list(map(hex, trees)), wrappers=[hex(c), hex(s)]))
    # Keep the observed group member and nested drop discrepancies explicit.
    different_tree = placed(bytes.fromhex(compiler['14']['tree']['body']), storage, tree_fields)
    result['child_limits'] = dict(writer_sizes=[compiler['14']['writer_size'], w.frames[writer]],
                                  local_tree_mismatch=diff(different_tree, w.body(storage)))
    result['disjoint_instructions'] = {hex(a): w.observed[a] for a in sorted(w.observed)}
    return code, records, result


def diff(a, b):
    assert len(a) == len(b)
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def compare(w, raw, candidate, result):
    code, records, proof = result
    # Only now expose the target, its unwind records, and the old sibling.
    bodies = [(START, code)] + records
    spans = []
    for pc, body in bodies:
        pos = w.offset(pc, len(body))
        actual = raw[pos:pos+len(body)]
        assert actual == body
        for i in range(len(body)):
            bad = bytearray(actual)
            bad[i] ^= 1
            assert diff(body, bad) == [i]
        spans.append(dict(va=hex(pc), size=len(body), reference_hex=actual.hex(),
                          placed_sha256=sha(body), raw_mismatches=diff(body, actual),
                          one_byte_rejections=len(body)))
    _, fdes = eh_frame_records(raw)
    assert [f for f in fdes if f['start'] == START] == [
        dict(start=START, end=START+len(code), fde=w.frame, cie=w.cie, lsda=w.lsda)]
    source = bytes.fromhex(candidate['body'])
    masked = {i for o in SLOTS for i in range(o, o+4)}
    assert set(diff(code, source)) <= masked
    pos = w.offset(ORIGINAL, 153)
    old = raw[pos:pos+153]
    previous = {o: a for o, (_, a) in operands(decode(old, ORIGINAL), ORIGINAL).items()}
    assert placed(source, ORIGINAL, previous) == old
    links = {o: a for o, (_, a) in operands(decode(code, START), START).items()}
    assert [k for k in SLOTS if links[k] != previous[k]] == [60, 85, 112, 135]
    # Reconstruct the old registration from its four filled operands. Its
    # hash binds the exact historical slice even if the shard later moves.
    prior = bytearray(old)
    for o in (24, 44, 143, 149):
        put(prior, o, previous[o]-4-(START+o))
    assert sha(prior) == '35f7df0b7154765599753e64ba6d5e7b86d91ccd0a44ebf40ec9af4ff9cedf40'
    assert diff(code, prior) == [61, 86, 87, 113, 136, 137]
    alternatives = {'archive_writer_and_tree': previous, 'contract_tree': {85: 0x2471a30, 135: 0x2471a30},
                    'loader_tree': {85: 0x392dd50, 135: 0x392dd50},
                    'other_panic_location': {85: 0x524dc50, 135: 0x524dc50},
                    'another_context_writer': {60: 0x2ab4880, 112: 0x2ab4880}}
    rejects = {}
    for name, alt in alternatives.items():
        wrong = placed(source, START, links | alt)
        rejects[name] = diff(code, wrong)
        assert rejects[name] and set(rejects[name]) <= masked
    proof.update(node115_sha256=SHA, complete_spans=spans,
                 object_raw_equal=len(code)-len(diff(code, source)), non_operand_equal=len(code)-len(masked),
                 prior_sha256=sha(prior), prior_mismatches=diff(code, prior),
                 earlier_referents={str(k): hex(v) for k, v in previous.items()},
                 rejected_placements=rejects, withheld=[[hex(p), n] for p, n in w.holes],
                 fill_bytes=[0, 204], exact_after_link=len(code), final_mask_bytes=0)
    return code, (json.dumps(proof, indent=2, sort_keys=True) + '\n').encode()


def main():
    if sys.argv[1:] not in ([], ['--write']):
        raise SystemExit('usage: python3 -B replay.py [--write]')
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    assert sha(raw) == SHA
    obj = (HERE/'compiler.json').read_bytes()
    assert sha(obj) == '0778f1b96ec1ce2d984921d9b3bf7619ce0649b2a9f7be8b0c4241515808019d'
    compiler = json.loads(obj)
    candidate = compiler['14']
    w = Withheld(raw, candidate, 0)
    result = bind(w, compiler)
    assert result == bind(Withheld(raw, candidate, 0xcc), compiler)
    code, report = compare(w, raw, candidate, result)
    print('static node115', sha(raw))
    print('prediction with zero and 0xcc fills identical, 8 resolved fields')
    for name, body in [('placed.bin', code), ('comparison.json', report)]:
        f = HERE/name
        if sys.argv[1:]:
            f.write_bytes(body)
        assert f.read_bytes() == body
        print(name, len(body), sha(body))
    print('prior 147/153, linked 153/153, CIE 32/32, FDE 60/60, LSDA 36/36')
    print('291 byte flips and 5 masked false positives rejected')
    print('child limits', result[2]['child_limits'])


if __name__ == '__main__':
    main()
