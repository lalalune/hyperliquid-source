#!/usr/bin/env python3
"""RE-009 #3910. Predict every operand without access to the twelve bodies."""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import Counter
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

from extract import only, require, word

sys.path.insert(0, str(Path.cwd() / 'tools'))
from fde_extents import eh_frame_records  # noqa: E402

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
GROUPS = ((0x3d48680,), (0x3d4c6a0, 0x3d4c7c0, 0x3d4cbe0, 0x3d4d000),
          (0x57c4620, 0x57c4710, 0x57c4870, 0x57c48f0),
          (0x57c58d0, 0x57c5cf0, 0x57c6110))
WINDOWS = dict(zip(sum(GROUPS, ()), (121, 282, 1056, 1056, 1056, 240, 345,
                                      121, 244, 1056, 1056, 1056), strict=True))
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(b):
    return sha256(b).hexdigest()


def occurrences(data, text):
    i = data.find(text)
    while i != -1:
        yield i
        i = data.find(text, i+1)


def put(buf, i, value):
    struct.pack_into('<i', buf, i, value)


def delta(b, c):
    require(len(b) == len(c), 'extent')
    return sum(x != y for x, y in zip(b, c))


def decode(b, start):
    ins = list(MD.disasm(b, start))
    require(ins and ins[-1].address + ins[-1].size == start + len(b), 'code extent')
    for i in ins:
        if i.mnemonic in ('call', 'jmp') and i.operands[0].type == cs.x86.X86_OP_IMM:
            if i.imm_size == 4:
                yield i.address - start + i.imm_offset, i, i.operands[0].imm
        elif i.disp_size == 4 and any(
            x.type == cs.x86.X86_OP_MEM and x.mem.base == cs.x86.X86_REG_RIP
            for x in i.operands
        ):
            yield i.address - start + i.disp_offset, i, i.address + i.size + i.disp


class Witness:
    """Separate reads of external code and data from the final scored comparison."""
    def __init__(self, image, compiler):
        elf = ELFFile(BytesIO(image))
        secs = {s.name: s for s in elf.iter_sections()}
        self.segs = [(p['p_vaddr'], p['p_vaddr'] + p['p_filesz'], p['p_offset'] - p['p_vaddr'])
                     for p in elf.iter_segments() if p['p_type'] == 'PT_LOAD']
        hdr = secs['.eh_frame_hdr']
        h = hdr.data()
        base = hdr['sh_addr']
        require(h[:4] == b'\x01\x1b\x03\x3b' and word(h, 8) == 135313, 'unwind header')
        self.fde = {base + pc: base + entry for pc, entry in struct.iter_unpack('<ii', h[12:])}
        require(len(self.fde) == 135313, 'unwind starts')
        self.starts = sorted(self.fde)
        self.t0 = secs['.text']['sh_addr']
        self.r0 = secs['.rodata']['sh_addr']
        self.ro = secs['.rodata'].data()
        self.got_min = secs['.got']['sh_addr']
        self.got_max = self.got_min + secs['.got']['sh_size']
        self.dyn = {}
        symbols = secs['.dynsym']
        for section in ('.rela.dyn', '.rela.plt'):
            for addr, info, add in struct.iter_unpack('<QQq', secs[section].data()):
                kind = info & 0xffffffff
                if kind == 8:
                    self.dyn[addr] = add
                elif kind in (6, 7):
                    self.dyn[addr] = symbols.get_symbol(info >> 32).name
        plt = secs['.plt']
        self.stubs = {}
        for i, b in enumerate(struct.iter_unpack('16s', plt.data())):
            stub = plt['sh_addr'] + 16*i
            if b[0][:2] == b'\xff\x25':
                slot = stub + 6 + word(b[0], 2)
                self.stubs[self.dyn[slot]] = stub
        # No fields of the twelve callers or their FDEs survive in the prediction input.
        sample = bytearray(image)
        frames = {len(bytes.fromhex(r['body'])): len(bytes.fromhex(r['fde']))
                  for r in compiler.values() if 'fde' in r}
        for pc, n in WINDOWS.items():
            for addr, size in ((pc, n), (self.fde[pc], frames[n])):
                i = self.offset(addr, size)
                sample[i:i+size] = bytes([0xcc])*size
        self.buf = bytes(sample)
        self.text = self.read(self.t0, secs['.text']['sh_size'])
        self.proofs = []
        self.extras = []

    def offset(self, addr, size):
        return only(addr + d for i, end, d in self.segs if i <= addr and addr + size <= end)

    def read(self, addr, size):
        off = self.offset(addr, size)
        return self.buf[off:off+size]

    def body(self, pc):
        require(pc not in WINDOWS, 'held-out FDE')
        f = self.fde[pc]
        require(f + 8 + word(self.read(f, 16), 8) == pc, 'external FDE')
        return self.read(pc, word(self.read(f, 16), 12))

    @lru_cache(None)
    def calls(self, pc):
        return {o: (i, t) for o, i, t in decode(self.body(pc), pc)}

    def ref(self, pc, off, mnemonic='call'):
        ins, dest = self.calls(pc)[off]
        require(ins.mnemonic == mnemonic and ins.address + ins.size == pc + off + 4,
                f'witness at {pc:x}+{off}')
        edge = [pc, off, ins.address, ins.bytes.hex(), dest]
        if edge not in self.proofs:
            self.proofs.append(edge)
        return dest

    def got(self, dest):
        return only(a for a, v in self.dyn.items()
                    if self.got_min <= a < self.got_max and v == dest)

    def search(self, row):
        # Match a separate template over all full FDEs without reading selected bodies.
        data = bytes.fromhex(row['body'])
        fields = row['fields']
        mask = {p for a, *_ in fields for p in range(a, a+4)}
        result = []
        for off in occurrences(self.text, data[:fields[0][0]]):
            p = self.t0 + off
            if p in self.fde and p not in WINDOWS:
                actual = self.body(p)
                if len(actual) == len(data) and all(
                    x == y or i in mask for i, (x, y) in enumerate(zip(actual, data))
                ):
                    result.append(p)
        return result

    def literal(self, data):
        return [self.r0 + n for n in occurrences(self.ro, data)]

    def location(self, addr, obj):
        file = obj['file'].encode()
        require(self.read(addr, 24).hex() == obj['raw'] and
                self.read(self.dyn[addr], len(file)) == file, 'Location')
        return addr


def link(pc, row, resolve):
    """The effective RIP destination is symbol + addend + 4."""
    b = bytearray.fromhex(row['body'])
    fields = {off: (ins, dest) for off, ins, dest in decode(bytes(b), pc)}
    symbols = {}
    predictions = []
    for off, kind, add, name, index in row['fields']:
        ins, _ = fields[off]
        require(ins.address + ins.size == pc+off+4 and word(b, off) == 0, 'operand')
        require((kind == 4 and ins.imm_size == 4) or
                (kind in (2, 9) and ins.disp_size == 4), 'reference encoding')
        symbol = resolve(off, name)
        require(symbols.setdefault(index, symbol) == symbol, 'inconsistent symbol')
        put(b, off, symbol + add - (pc + off))
        predictions.append([off, symbol + add + 4])
    after = {o: dest for o, _, dest in decode(bytes(b), pc)}
    require(all(after[o] == t for o, t in predictions), 'decode after placement')
    return bytes(b), predictions


def external(w, c):
    """Only disjoint published source links. Never read the account-delete result."""
    out = {}
    proof = {}
    for suffix, symbols in {
        'rocksdb-snappy-source-link': ('rocksdb_writebatch_create', 'rocksdb_writebatch_delete',
                                       'rocksdb_writebatch_destroy'),
        'rocksdb-snappy-text-tail': ('rocksdb_writebatch_count',),
        'jemalloc-source-link': ('_rjem_malloc', '_rjem_sdallocx'),
        'std-table-link': ('Once4call',), 'std-vtable-link': ('rust_eh_personality',),
        'sysroot-call-link': ('panic_in_cleanup', 'unwrap_failed'),
        'sysroot-shared-bindings-link': ('expect_failed',),
        'std-panic-alias-link': ('panic_poisoned',),
        'p256-keccak-sha2-link': ('panic_const_add_overflow',),
        'reserve-growth': ('handle_error',),
    }.items():
        reserve = suffix == 'reserve-growth'
        folder = ITEMS / (('RE-001-node115-' if reserve else 'RE-002-node115-') + suffix)
        meta = json.loads((folder / ('comparison.json' if reserve else 'linked-comparison.json')).read_bytes())
        code = (folder / ('linked.bin' if reserve else 'linked-code.bin')).read_bytes()
        for key in symbols:
            def names(r):
                return [r.get('source_symbol') or r.get('symbol') or
                        r['builds'][0]['symbol']]
            r, sym = only((r, s) for r in meta['records'] for s in names(r) if s.endswith(key))
            if 'start' in r:
                pc = int(str(r['start']), 0)
            else:
                pc = int(r['id'].split('-')[-1], 16)
            data = w.body(pc)
            require(code[r['offset']:r['offset']+len(data)] == data and
                    sha(data) == r.get('sha256', r.get('linked_sha256')), key)
            out[sym] = w.got(pc) if key != 'rust_eh_personality' else only(
                a for a, v in w.dyn.items() if v == pc)
            proof[sym] = [pc, out[sym], suffix, sha(data)]
    # format_inner is relocation-qualified in the source census.
    root = ITEMS / 'RE-002-node115-thinlto-std-vendor-census'
    fmt = only(r for r in json.loads((root / 'census.json').read_bytes())['records']
               if r['symbol'].endswith('12format_inner') and r['sysroot'])
    pc = fmt['start']
    require(sha(w.body(pc)) == fmt['target_body_sha256'], 'format_inner')
    out[fmt['symbol']] = w.got(pc)
    proof[fmt['symbol']] = [pc, out[fmt['symbol']], root.name, sha(w.body(pc))]
    out['memcpy'] = w.got('memcpy')
    out['_Unwind_Resume'] = w.stubs['_Unwind_Resume']
    # This variant used 0x2a0e680 as its reference. The adjacent account-delete
    # candidate depended on the held-out slot delete and is excluded.
    batch = ITEMS / 'RE-009-i3910-account-batch'
    db = only(r for r in json.loads((batch / 'census.json').read_bytes())['records']
              if r['sibling'] == 0x2a0e680)
    code = (batch / 'bodies.bin').read_bytes()
    i, pc = db['source_offset'], db['start']
    require(code[i:i+365] == w.body(pc) and sha(code[i:i+365]) == db['placed_sha256'],
            'DBCommon::write')
    name = only(k for _, _, _, k, _ in c['delete']['fields'] if 'DBCommon' in k)
    out[name] = pc
    proof[name] = [pc, pc, batch.name, db['placed_sha256']]
    return out, proof


def extra(w, pc, row, ext, local):
    """Rebuild complete disjoint control bodies and record their independently placed fields."""
    def resolver(off, name):
        return local[off] if off in local else ext[name]
    linked, fields = link(pc, row, resolver)
    require(w.body(pc) == linked, f'helper {pc:x}')
    w.extras.append([pc, len(linked), sha(linked), fields])
    return pc


def key_symbols(w, c, ext):
    get = w.ref
    # The disjoint readers resolve the logical keys and the two compiler copies
    # of each vector helper, without consulting any measured body.
    e_slot, e_hash = get(0x3d48700, 23), get(0x3d48830, 23)
    require(e_slot == only(w.search(c['slot'])), 'SlotKey shape')
    require(get(0x3c27a20, 345) == 0x3d4c6a0 and get(0x38c2a40, 427) == 0x3d48680,
            'EVM caller ownership')
    prefix = get(0x51eb190, 276)
    require(get(0x51eb190, 208) == 0x57c48f0 and prefix == 0x57c4620, 'height owner')
    rpc_hash = get(0x51eb7f0, 338)
    require(rpc_hash == get(0x51ebd90, 338) == 0x57c4710 and
            get(0x51eb7f0, 247) == get(0x51ebd90, 247) == 0x57c4870, 'hash owner')
    pairs = [(get(0x3d48700, 68), get(0x3d48700, 289)),
             (get(0x57c49f0, 670), get(0x57c49f0, 1728))]
    require(pairs == [(get(0x3d48830, 68), get(0x3d48830, 301)),
                      (get(0x57c5120, 653), get(0x57c5120, 1841))], 'key operations')
    require([j for j, _ in pairs] == w.search(c['prefix_key_join']), 'two concats')
    root = ITEMS / 'RE-002-node115-sort-reverse-link'
    linked = json.loads((root / 'linked-comparison.json').read_bytes())['records']
    for i, (caller, off, start, again) in enumerate(((0x3d9bdf0, 219, 569, 784),
                                                     (0x5b34100, 235, 574, 677))):
        j, drop = pairs[i]
        crate = ('db_table_delete', 'prefix_key')[i]
        join = c[crate+'_join']
        loc = w.location(get(caller, off, 'lea'), join['panic'])
        reserve = get(caller, start)
        require(reserve == get(caller, again), 'sibling reserve')
        r = only(r for r in linked if r['id'].endswith(f'-{reserve:x}'))
        extra(w, reserve, join['reserve'], ext, {96: r['binding']})
        require(sha(w.body(reserve)) == r['sha256'], 'reserve link')
        extra(w, j, join, ext, {247: reserve, 348: loc})
        extra(w, drop, c[crate+'_drop_pair'], ext, {})
    extra(w, e_slot, c['slot'], ext, {257: pairs[0][0], 355: pairs[0][1]})
    extra(w, e_hash, c['b256'], ext, {174: pairs[0][0], 295: pairs[0][1]})
    return {
        0x3d48680: ('suffix', {19: e_hash, 62: pairs[0][0], 109: pairs[0][1]}),
        0x3d4c6a0: ('delete', {37: e_slot, 84: pairs[0][0], 241: pairs[0][1]}),
        prefix: ('prefix', {167: pairs[1][0], 228: pairs[1][1]}),
        rpc_hash: ('b256', {174: pairs[1][0], 295: pairs[1][1]}),
        0x57c4870: ('suffix', {19: rpc_hash, 62: pairs[1][0], 109: pairs[1][1]}),
        0x57c48f0: ('height', {21: prefix, 107: pairs[1][0], 190: pairs[1][1]}),
    }


def lazy_and_writers(w, c, ext):
    get, d = w.ref, c['route_data']
    mode = get(0x1692ff0, 422, 'lea')
    config = get(0x15474d0, 8, 'mov')
    require(get(0x1692ff0, 110, 'mov') == get(0x1692ff0, 444, 'lea') == mode+24,
            'mode value and guard')
    require(w.dyn[mode] == 0x1568de0 and w.dyn[w.dyn[config]] == 0x17785f0, 'initializers')
    require(word(w.read(mode+24, 4), 0) == word(w.read(w.dyn[config]+80, 4), 0) == 3,
            'LazyLock state')
    values = dict.fromkeys((50, 121, 132, 160, 765, 850, 878), mode)
    values[439] = config
    # The probes have distinct compiler-unit references to the two Once locations.
    for role, owner, a, b, call in ((167, 0x1692ff0, 451, 458, 474),
                                   (815, 0x15474d0, 60, 67, 83)):
        vt = get(owner, a, 'lea')
        location = w.location(get(owner, b, 'lea'), d[str(role+7)])
        require(get(owner, call) == only(v for k, v in ext.items() if k.endswith('Once4call')),
                'Once call')
        require(vt+40 == location and w.read(vt, 40).hex() == d[str(role)]['raw']
                and [i for i in range(40) if vt+i in w.dyn] == [24, 32], 'vtable')
        for j, method in enumerate(d[str(role)]['methods']):
            pc = w.dyn[vt+24+j*8]
            # Nearest descriptor of the closure's 219:49 unwrap within this Once cluster.
            message = method['panic']
            addr = min((q for q in occurrences(w.read(location, 512), bytes.fromhex(message['raw']))
                        if location+q in w.dyn and w.dyn[location+q] == w.dyn[location]))
            panic = w.location(location+addr, message)
            extra(w, pc, method, ext, {method['fields'][0][0]: panic})
        values[role], values[role+7] = vt, location
    values[885], values[892] = values[167], values[174]
    # Archive-group writer is independent of the optional DHS writer.
    rpc = 0x5b57a00
    require(w.read(get(rpc, 89, 'lea'), 22) == b'evm_block_and_receipts', 'writer leaf')
    values[597], values[616] = get(rpc, 108), get(rpc, 125)
    require((w.dyn[values[597]], w.dyn[values[616]]) == (0x1546700, 0x1546000), 'writers')
    values[549] = only(w.literal(bytes.fromhex(d['549'])))
    return values


def router_tables(w, c, ext):
    d = c['route_data']
    prefixes, variants = d['prefixes'], d['names']
    require(len(prefixes) == len(variants) == 29, 'DbKind')
    pools = w.literal(''.join(prefixes).encode())
    require(len(pools) == 2, 'prefix copies')
    tables = []
    for base in pools:
        slot = only(a for a, v in w.dyn.items() if v == base and all(
            w.dyn.get(a+8*i) == base+2*i for i in range(29)))
        require(w.read(slot, 232) == bytes(232), 'prefix pointer table')
        tables.append(slot)
    # The input section is a length array followed by PC-relative string offsets.
    lengths = struct.pack('<29Q', *map(len, variants))
    debug = []
    for start in w.literal(lengths):
        offsets = start+len(lengths)
        if all(w.read(offsets + word(w.read(offsets, 116), 4*i), len(name)) == name.encode()
               for i, name in enumerate(variants)):
            debug.append(start)
    require(len(debug) == 2, 'Debug copies')
    shape = w.search(c['debug'])
    methods = []
    for addr in debug:
        pc = only(p for p in shape if w.calls(p)[6][1] == addr)
        methods.append(extra(w, pc, c['debug'], ext, {6: addr, 17: addr+232}))
    arc = w.ref(0x3cf05f0, 44)
    require(arc == w.ref(0x5b0a510, 44) == w.got(0x1697b60), 'native last owner')
    drop = c['drop_table']
    owners = [pc for pc in w.search(drop) if w.calls(pc)[44][1] == arc]
    candidates = [a for a in owners if w.body(a) == link(
        a, drop, lambda i, name: arc if i == 44 else ext[name])[0]]
    require(len(candidates) == 8, 'candidate table drops')
    pair_drops = (w.ref(0x3d48700, 289), w.ref(0x57c49f0, 1728))
    owners = [only({min(candidates, key=lambda p: abs(p-anchor)) for anchor in group})
              for group in zip(methods, pair_drops)]
    require(len(set(owners)) == 2 and all(abs(x-y) < 4096 for x,y in zip(owners, pair_drops)),
            'same-unit consecutive cleanups')
    for pc in owners:
        extra(w, pc, drop, ext, {44: arc})
    # Bound both alloc::BTreeMap index messages by disjoint string consumers.
    # Do not search for the measured strings or read a router displacement.
    panic = bytes.fromhex(d['920'])
    require(panic == b'no entry found for key', 'index text')
    # Find the db_hub.rs:25:38 owner in each copy. Its next Location is 51:18.
    groups = []
    string_bounds = []
    for i, (pc, loc, display, unwrap) in enumerate(((0x38b3ad0, 886, 825, 872),
                                                   (0x4e33ef0, 726, 668, 712))):
        first = w.ref(pc, loc, 'lea')
        require(w.read(first+8, 16) == struct.pack('<QII', 16, 25, 38)
                and w.dyn[first] == w.dyn[first+24], 'adjacent DbHub Location')
        second = w.location(first+24, d['927'])
        anchors = [w.ref(pc, off, 'lea') for off in (display, unwrap)]
        require(w.read(anchors[0], 9) == b'a Display' and w.read(anchors[1], 14) == b'called `Result',
                'DbHub pool anchors')
        if not i:
            lo = w.ref(0x38dbb60, 14, 'lea')
            hi = w.ref(0x38b5970, 435, 'lea')
            left, right = b'struct variant EvmDbSerde::NoEvmDb', b'description'
            require(w.read(0x38dbb60+18, 5) == b'\xba\x22\0\0\0', 'EVM text length')
        else:
            lo = w.dyn[first-16]
            hi = w.ref(0x4e34320, 1971, 'lea')
            left, right = b'struct IndexedArtifactSerde with 2 elements', b'%Y-%m-%dT%H:%M:%S%.3fZ'
            require(w.read(first-8, 8) == struct.pack('<Q', len(left)), 'RPC text length')
        msg = lo + len(left)
        require(w.read(lo, len(left)) == left and w.read(hi, len(right)) == right
                and msg + len(panic) == hi, 'bounded index literal')
        string_bounds.append([lo, msg, hi])
        require(max(abs(msg-anchor) for anchor in anchors) < 8192, 'panic message locality')
        groups.append({220: tables[i], 534: methods[i], 920: msg, 927: second, 995: owners[i]})
    require(groups[0][920] == w.ref(0x4524660, 914, 'lea') and
            groups[1][920] != w.ref(0x57c6530, 1704, 'lea'), 'separate open message copies')
    return groups, dict(prefix_pools=pools, prefix_tables=tables,
                        debug_names=debug, index_bounds=string_bounds, table_candidates=candidates)


def pending_trees(w, ext):
    """Follow the constructor *consumers* to their independent cleanup dispatch."""
    get = w.ref
    rpc = 0x5b57a00
    require(get(0x51cf360, 0x51d04f9+1-0x51cf360) == rpc and
            get(rpc, 267) == get(rpc, 308), 'RPC ownership')
    routes = [
        # kind, owner, instruction, selector's route cleanup, width
        (21, rpc, 0x5b57a26, get(rpc, 295), 48),
        (22, rpc, 0x5b57a3b, get(rpc, 280), 48),
        (23, 0x51cf360, 0x51d04e1, get(rpc, 267), 32),
    ]
    for kind, call, init, width in ((26, 0x38c284a, 0x38c2867, 36),
                                    (27, 0x38c287c, 0x38c2899, 48),
                                    (28, 0x38c28ae, 0x38c28c8, 72)):
        pc = 0x38c2690
        constructor = get(pc, init+1-pc)
        require(len(w.body(constructor)) == 736, 'loaded table')
        routes.append((kind, pc, call, get(constructor, 718), width))
    # Independent second build retained in the pending-tree packet, with its
    # own insertion and replacement context. Resolve the anonymous panic record
    # from other, disjoint 849-byte drops in the two units.
    path = ITEMS / 'RE-009-node115-pending-tree-release'
    old = json.loads((path / 'records.json').read_bytes())['records']
    raw = bytes.fromhex((path / 'rebuilt.hex').read_text(encoding="utf-8"))
    selected = {}
    seen = set()
    for kind, owner, ins, drop, width in routes:
        require(w.read(ins-8, 5) == b'\xbe' + struct.pack('<I', kind), 'selector')
        pc = get(owner, ins+1-owner)
        group = int(kind < 24)
        tail, cleanup = [(78, 121), (85, 135)][group]
        tree = get(drop, tail, 'jmp')
        require(tree == get(drop, cleanup) and tree not in WINDOWS, 'tree unwind')
        entry = only(r for r in old if r['stride'] == width and
                     (r['start'] >> 24) == (tree >> 24))
        require(entry['start'] == tree and len(w.body(tree)) == 849 and
                word(w.body(tree), 92) == 10 + 11*width, 'tree stride')
        selected[pc] = (group, tree, width, kind)
        if tree in seen:
            continue
        seen.add(tree)
        i = entry['source_offset']
        code = raw[i:i+849]
        require(sha(code) == entry['source_body_sha256'], 'tree compiler object')
        symbols = {r['offset']: r.get('symbol', '.data.rel.ro') for r in entry['bindings']}
        fields = [[r['offset'], r['kind'], r['addend'], symbols[r['offset']], n]
                  for n, r in enumerate(entry['relocations'])]
        msg = get((0x38edac0, 0x51b50f0)[group], 835, 'lea')
        require(w.read(msg+8, 16) == struct.pack('<QII', 95, 600, 48)
                and w.read(w.dyn[msg], 95).endswith(b'/btree/navigate.rs'), 'tree Location')
        extra(w, tree, dict(body=code.hex(), fields=fields), ext, {835: msg})
    require(len(seen) == 5 and len(selected) == 6, 'dispatch cardinality')
    return selected


def roles(key, row, c):
    """Bind direct fields to named compiler sections before any placement."""
    if key.startswith('route'):
        expected = dict.fromkeys((50, 121, 132, 160, 765, 850, 878), 'BUILD_MODE')
        expected.update({167: 'anon', 174: 'anon', 220: '.data.rel.ro..Lswitch.table.',
                         439: 'STATIC_CONFIG', 534: c['debug']['symbol'], 549: '.Lanon',
                         597: 'Writer5daily', 616: 'Writer6hourly', 815: 'anon', 822: 'anon',
                         885: 'anon', 892: 'anon', 920: '.rodata..Lanon',
                         927: '.data.rel.ro..Lanon', 995: c['drop_table']['symbol'],
                         1038: 'btree..map..BTreeMap'})
        alias = {f[0]: f[4] for f in row['fields']}
        require(alias[167] == alias[885] != alias[815] and alias[174] == alias[892] != alias[822],
                'independent compiler units')
    else:
        join, pair, extra_key = {
            'suffix': (62, 109, {19: 'b256'}), 'delete': (84, 241, {37: 'slot'}),
            'prefix': (167, 228, {}), 'b256': (174, 295, {}), 'height': (107, 190, {21: 'prefix'}),
        }[key]
        expected = {off: c[called]['symbol'] for off, called in extra_key.items()}
        prefix = 'db_table_delete' if key == 'delete' else 'prefix_key'
        expected[join] = c[prefix + '_join']['symbol']
        expected[pair] = c[prefix + '_drop_pair']['symbol']
    for off, kind, add, name, _ in row['fields']:
        if off in expected:
            require(expected.pop(off) in name, f'{key} field {off}')
        require(add == (20 if key.startswith('route') and off in (50, 121, 160, 765, 878) else -4),
                'PC relative addend')
        if key.startswith('route') and off in (50, 121, 132, 160, 167, 174, 220, 534, 549, 765,
                                               815, 822, 850, 878, 885, 892, 920, 927):
            require(kind == 2, 'PC32')
    require(not expected, 'missing compiler operand')


def plan(w, c):
    ext, calls = external(w, c)
    targets = key_symbols(w, c, ext)
    common = lazy_and_writers(w, c, ext)
    groups, pools = router_tables(w, c, ext)
    owners = pending_trees(w, ext)
    for pc, (group, tree, width, kind) in owners.items():
        require(pc in WINDOWS and WINDOWS[pc] == 1056, 'route address')
        require(c['route_data']['prefixes'][kind] ==
                {21: 'Et', 22: 'En', 23: 'Eb', 26: 'Ea', 27: 'Ec', 28: 'Es'}[kind], 'selector type')
        require(min(groups, key=lambda g: abs(pc-g[534])) == groups[group],
                'closest DbKind witness')
        row = c[f'route{width}']
        tree_layout = row['tree']
        require([word(w.body(tree), i) for i in (44, 92)] == tree_layout[:2], 'cleanup layout')
        targets[pc] = (f'route{width}', {**common, **groups[group], 1038: tree})
    require(targets.keys() == WINDOWS.keys(), 'measured set')
    bodies = {}
    for pc in WINDOWS:
        key, local = targets[pc]
        roles(key, c[key], c)

        def resolve(off, name):
            return local[off] if off in local else ext[name]
        data, refs = link(pc, c[key], resolve)
        require(len(data) == WINDOWS[pc], 'source extent')
        bodies[pc] = key, data, refs
    return bodies, dict(call_sources=calls, pools=pools, owners=owners, xrefs=w.proofs,
                        helper_links=w.extras), ext['rust_eh_personality']


def exception_plan(w, c, bodies, personality):
    """Use the separate .eh_frame_hdr and *preceding* exception records.

    Predict the selected .eh_frame bytes before exposing any held-out FDE.
    Adjacent descriptors here use one-byte ULEBs, 4-byte alignment, and
    either a cleanup-only table or the one catch-all form emitted by rustc.
    """
    result = {}
    common = {}
    bounds = []
    by_fde = {f: pc for pc, f in w.fde.items()}
    for group in GROUPS:
        prev = w.starts[bisect_right(w.starts, group[0])-2]
        f = w.fde[prev]
        fde = w.read(f, 21)
        require(fde[16] == 4 and word(fde, 0)+4+f == w.fde[group[0]], 'adjacent frame')
        cie = f+4-word(fde, 4)
        ls = f+17+word(fde, 17)
        h = w.read(ls, 4)
        if h[:3] == b'\xff\xff\x01' and h[3] < 128:
            used = (4 + h[3] + 3) & ~3
        else:
            require(h[:2] == b'\xff\x9b' and h[2] < 128 and h[3] == 1, 'LSDA form')
            used = 3 + h[2] + 4
            require(used % 4 == 0 and w.read(ls+used-4, 4) == bytes(4), 'catch-all padding')
        ls += used
        first_ls = ls
        if group == GROUPS[0]:
            # There are three indistinguishable 16-byte sections here. Predict
            # by the ordinal of the B256 specialization among the three readers.
            keys = [w.ref(0x3d48700, 23), w.ref(0x3d48830, 23), w.ref(0x3d48970, 28)]
            nxt = w.fde[0x3d48700]+17
            n = len(bytes.fromhex(c['suffix']['lsda']))
            require(keys == sorted(keys) and nxt + word(w.read(nxt, 4), 0) == ls + 3*n,
                    'three suffix LSDA slots')
            ls += n*keys.index(w.ref(0x3d48830, 23))
        end_frame = w.fde[group[0]]
        for pc in group:
            obj = c[bodies[pc][0]]
            ci = bytearray.fromhex(obj['cie'])
            put(ci, 19, personality-(cie+19))
            require(common.setdefault(cie, ci.hex()) == ci.hex(), 'shared CIE')
            f = w.fde[pc]
            fd = bytearray.fromhex(obj['fde'])
            require(word(fd, 12) == len(bodies[pc][1]) and word(fd, 0)+4 == len(fd), 'FDE size')
            require(f == end_frame, 'consecutive FDEs')
            end_frame += len(fd)
            put(fd, 4, f+4-cie)
            put(fd, 8, pc-(f+8))
            put(fd, 17, ls-(f+17))
            result[pc] = dict(fde_va=f, cie_va=cie, lsda_va=ls, fde=fd.hex(), lsda=obj['lsda'])
            ls += len(bytes.fromhex(obj['lsda']))
        # The next physical FDE need not have the next .text address. Select it
        # by address in .eh_frame_hdr, independent of any measured FDE contents.
        successor = by_fde[end_frame]
        require(successor not in WINDOWS and successor > group[-1], 'external successor')
        following = w.read(end_frame, 21)
        end_ls = end_frame + 17 + word(following, 17)
        require(following[16] == 4 and end_frame+4-word(following, 4) == cie and
                end_frame+8+word(following, 8) == successor, 'neighboring frame')
        require(end_ls == ls + (16 if group == GROUPS[0] else 0), 'LSDA upper bound')
        bounds.append(dict(group=list(group), preceding=prev, following=successor,
                           fde_span=[w.fde[group[0]], end_frame], lsda_span=[first_ls, end_ls]))
    require(len(common) == 1, 'single CIE')
    return result, common, bounds


def compare(raw, w, c, bodies, proof, cies, frames):
    _, all_frames = eh_frame_records(raw)
    actual_frames = {r['start']: r for r in all_frames if r['start'] in WINDOWS}
    controls = Counter()
    records = []
    placed = bytearray()
    panic = bytes.fromhex(c['route_data']['920'])
    messages = w.literal(panic)
    require(len(messages) == 5, 'pooled messages')

    def read(address, size):
        off = w.offset(address, size)
        return raw[off:off+size]

    def match(addr, fragment, category):
        actual = read(addr, len(fragment))
        require(fragment == actual, f'{category} mismatch at {addr:x}')
        require(fragment[:-1] != actual, 'truncated section')
        controls[category+'_truncated'] += 1
        # Use the same exact-byte predicate for source mutations and alternate
        # bindings. Every position, including all operand bytes, is compared.
        mutated = bytearray(fragment)
        for k in range(len(mutated)):
            mutated[k] ^= 1
            require(mutated != actual, 'mutation accepted')
            mutated[k] ^= 1
            controls[category+'_bit'] += 1
        for nearby in (-1, 1):
            require(fragment != read(addr+nearby, len(fragment)), 'shifted start')
            controls[category+'_shift'] += 1

    for addr, data in cies.items():
        match(addr, bytes.fromhex(data), 'cie')
    for _, addr, _ in proof['pools']['index_bounds']:
        match(addr, panic, 'literal')
    for pc, (key, body, refs) in bodies.items():
        obj = c[key]
        src = bytes.fromhex(obj['body'])
        require(len(body) == len(src) == WINDOWS[pc], 'bad extent')
        frame = frames[pc]
        rec = actual_frames[pc]
        require(rec['end'] == pc+len(src) and all(
            rec[k] == frame[k+'_va'] for k in ('fde', 'cie', 'lsda')), 'FDE binding')
        match(pc, body, 'code')
        for kind in ('fde', 'lsda'):
            match(frame[kind+'_va'], bytes.fromhex(frame[kind]), kind)
        for off in (4, 8, 17):
            fde = bytearray.fromhex(frame['fde'])
            fde[off:off+4] = bytes(4)
            require(fde != read(frame['fde_va'], len(fde)), 'absent FDE field')
            controls['fde_field_deleted'] += 1
        if pc == GROUPS[0][0]:
            require(all(read(frame['lsda_va'] + shift, 16).hex() == frame['lsda']
                        for shift in (-16, 16)), 'identical alternatives')
            for shift in (-16, 16):
                fde = bytearray.fromhex(frame['fde'])
                put(fde, 17, word(fde, 17) + shift)
                require(fde != read(frame['fde_va'], len(fde)), 'sibling LSDA selected')
                controls['sibling_lsda'] += 1
        actual = read(pc, len(body))
        operands = set()
        for off, dest in refs:
            for j in range(off, off+4):
                require(j not in operands and src[j] == 0, 'bad field')
                operands.add(j)
            choices = [dest+1]
            if key.startswith('route'):
                if off == 995:
                    choices += [v for v in proof['pools']['table_candidates'] if v != dest]
                if off == 920:
                    choices += [v for v in messages if v != dest]
                if off == 1038:
                    choices += sorted({t for _, t, _, _ in proof['owners'].values() if t != dest})
                if off in (220, 534, 927):
                    peer = 0x57c58d0 if pc < 0x5000000 else 0x3d4c7c0
                    choices.append(dict(bodies[peer][2])[off])
            for alt in choices:
                mutant = bytearray(body)
                put(mutant, off, alt - (pc+off+4))
                require(mutant != actual, 'wrong destination')
                controls['destination_plus_one' if alt == dest+1 else 'alternate_binding'] += 1
        require(all(a == b or j in operands for j, (a,b) in enumerate(zip(src, actual))),
                'unplaced instruction mismatch')
        records.append(dict(start=pc, end=rec['end'], source_offset=len(placed), template=key,
                            source_body_sha256=sha(body), target_body_sha256=sha(actual),
                            unlinked_sha256=sha(src), unlinked_equal=len(body)-delta(src, actual),
                            fields=refs, relocations=[], unwind=frame))
        placed += body
    return records, placed, controls


def data_windows(w, c, frames, proof):
    """Propose only unambiguous contributions. No CIE or all-pointer arrays."""
    rows = []
    for pc, f in frames.items():
        if pc in GROUPS[0]:
            continue  # three identical LSDA slots, ordinal hypothesis only
        for name, section in (('fde', '.eh_frame'), ('lsda', '.gcc_except_table')):
            a = f[name+'_va']
            value = bytes.fromhex(f[name])
            rows.append((a, value, section, pc, name.upper()))
    for _, a, _ in proof['pools']['index_bounds']:
        # All three router copies in this unit use the same index text.
        owners = [pc for pc, g in proof['owners'].items()
                  if proof['pools']['index_bounds'][g[0]][1] == a]
        require(len(owners) == 3, 'literal ownership')
        rows.append((a, bytes.fromhex(c['route_data']['920']), '.rodata',
                     sorted(owners), 'BTreeMap::index diagnostic'))
    out = bytearray()
    items = []
    root = 'research/work-items/RE-009-i3910-shard-placement/'
    for a, value, section, owner, name in sorted(rows):
        require(not any(a+i in w.dyn for i in range(len(value))), 'unrecorded relocation')
        if isinstance(owner, list):
            label = name+' for routers '+', '.join(hex(pc) for pc in owner)
            basis = 'Whole compiler literal bounded by two independently referenced strings'
            dependency = dict(dependency='rust-alloc')
        else:
            label = f'Storage {name} for {owner:#x}'
            basis = ('Whole compiler FDE with CIE, code and LSDA fields placed between external frames'
                     if name == 'FDE' else
                     'Whole compiler LSDA in a run bounded by external neighboring FDEs')
            dependency = {}
        source = dict(path=root+'data.bin', encoding='binary', offset=len(out),
                      length=len(value), body_sha256=sha(value))
        items.append(dict(id=f'node115-storage-shard-{a:x}', target='node115', component='storage',
                          **dependency, label=label, section=section, address=a, size=len(value),
                          target_body_sha256=sha(value), source=source,
                          source_kind='rustc 1.95.0 ThinLTO post-optimization object at #115 VAs',
                          boundary_basis=basis, evidence=root+'records.json', relocations=None))
        out += value
    return out, items


def self_test(raw, w, c, plan_without_fields, records):
    # Test the separating boundary itself. Alter all measured instructions,
    # frame records and exception tables in memory, *including their first four
    # bytes*, then repeat the predictor. The target digest is checked before this.
    from copy import deepcopy

    regions = []
    for r in records:
        f = r['unwind']
        for addr, n in ((r['start'], r['end'] - r['start']),
                        (f['fde_va'], len(bytes.fromhex(f['fde']))),
                        (f['lsda_va'], len(bytes.fromhex(f['lsda'])))):
            regions.append((w.offset(addr, n), n))
    alias, = plan_without_fields[4].keys()
    regions.append((w.offset(alias, 32), 32))
    for _, start, end in plan_without_fields[1]['pools']['index_bounds']:
        regions.append((w.offset(start, end-start), end-start))
    for fill in (0, 0xcc):
        challenge = bytearray(raw)
        for pos, size in regions:
            challenge[pos:pos+size] = bytes([fill])*size
        other = Witness(bytes(challenge), c)
        del challenge
        b, p, e = plan(other, c)
        f, shared, bounds = exception_plan(other, c, b, e)
        require((b, p, e, f, shared, bounds) == plan_without_fields, 'operand peek')
        print(f'held-out code + CIE + FDE + LSDA + literal: {len(regions)} spans, '
              f'{sum(n for _, n in regions)} bytes filled with {fill:#04x}, identical prediction')
        other.calls.cache_clear()

    def reject(reason, action, failure):
        try:
            action()
        except ValueError as error:
            require(failure in str(error), f'unexpected rejection: {error}')
            print('rejected', reason)
            return
        raise ValueError('accepted '+reason)

    ext, _ = external(other, c)
    row = c['route48']
    for reason, off, pos, val, failure in (
        ('shared Once Location', 822, 4, 2, 'independent compiler units'),
        ('wrong call symbol', 597, 3, '_ZN9db_router6Writer6hourly', 'field 597'),
        ('state addend +4', 50, 2, 24, 'PC relative addend'),
        ('GOT for PC32', 534, 1, 9, 'PC32'),
    ):
        bad = deepcopy(row)
        only(r for r in bad['fields'] if r[0] == off)[pos] = val
        reject(reason, lambda: roles('route48', bad, c), failure)
    bad = deepcopy(row)
    bad['fields'] = [r for r in row['fields'] if r[0] != 1038]
    reject('absent tree operand', lambda: roles('route48', bad, c), 'missing compiler')
    bad = deepcopy(c)
    bad['route_data']['prefixes'][21:23] = ['En', 'Et']
    reject('swapped transaction / block number prefixes',
           lambda: router_tables(other, bad, ext), 'prefix copies')
    bad = deepcopy(c)
    bad['route_data']['920'] = bad['route_data']['920'][2:]
    reject('truncated Rust literal', lambda: router_tables(other, bad, ext), 'index text')
    bad = deepcopy(c)
    bad['route_data']['927']['file'] = 'db/src/Db_hub.rs'
    reject('incorrect DB Location path',
           lambda: other.location(dict(b[0x3d4c7c0][2])[927], bad['route_data']['927']), 'Location')
    # Mutate a disjoint witness after extraction, not a proposed body.
    ext['rocksdb_writebatch_delete'] = ext['rocksdb_writebatch_count']
    pc = 0x3d4c6a0
    key, local = key_symbols(other, c, ext)[pc]
    reject('delete changed to count', lambda: require(link(
        pc, c[key], lambda i, s: local[i] if i in local else ext[s]
    )[0] == b[pc][1], 'wrong edge'), 'wrong edge')
    other.dyn[dict(b[0x57c58d0][2])[597]] = 0
    reject('missing daily writer target', lambda: lazy_and_writers(other, c, ext), 'writers')


def run(args):
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    require(sha(raw) == DIGEST, 'node #115 digest')
    print('RE-009 #3910 Linux x86-64 node #115', DIGEST)
    c = json.loads((HERE / 'compiler.json').read_bytes())
    w = Witness(raw, c)
    bodies, proof, slot = plan(w, c)
    frames, common, bounds = exception_plan(w, c, bodies, slot)
    # Only here can any predicted bytes be compared with their held-out counterparts.
    records, placed, checks = compare(raw, w, c, bodies, proof, common, frames)
    data, items = data_windows(w, c, frames, proof)
    require(len(items) == 24 and len(data) == 1360, 'unambiguous file-backed data')
    print('start       object  placed   RELA   FDE  LSDA')
    for r in records:
        f = r['unwind']
        print(f"{r['start']:#010x} {r['unlinked_equal']:6} {r['end']-r['start']:7}"
              f" {len(r['fields']):6} {len(f['fde'])//2:5} {len(f['lsda'])//2:5}")
    summary = dict(windows=len(records), unlinked_equal=sum(r['unlinked_equal'] for r in records),
                   placed_equal=len(placed), fields=sum(len(r['fields']) for r in records),
                   residual_fields=0, cie_bytes=sum(len(v)//2 for v in common.values()),
                   fde_bytes=checks['fde_bit'], lsda_bytes=checks['lsda_bit'],
                   disjoint_helpers=len(w.extras), disjoint_xrefs=len(w.proofs),
                   data_windows=len(items), data_bytes=len(data))
    print('comparison', json.dumps(summary, sort_keys=True))
    print('rejections', json.dumps(checks, sort_keys=True))
    print('placed.bin', sha(placed))
    print('data.bin', sha(data))
    obj = dict(target_sha256=DIGEST, summary=summary, controls=checks, records=records,
               evidence=proof, cies=common, exception_bounds=bounds, placed_sha256=sha(placed),
               data_sha256=sha(data), data_windows=items)
    if args.self_test:
        self_test(raw, w, c, (bodies, proof, slot, frames, common, bounds), records)
    for file, body in (('records.json', (json.dumps(obj, indent=1, sort_keys=True)+'\n').encode()),
                       ('placed.bin', placed), ('data.bin', data)):
        path = HERE/file
        if args.write:
            path.write_bytes(body)
        else:
            require(path.read_bytes() == body, 'stale '+file)
    if args.shard:
        shard = dict(schema_version=1, windows=[], data_windows=items)
        with args.shard.open('x') as stream:
            stream.write(json.dumps(shard, separators=(',', ':'))+'\n')
    print('OK')


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--write', action='store_true', help='regenerate this packet only')
    ap.add_argument('--shard', type=Path, help='write proposed data shard to a new file')
    ap.add_argument('--self-test', action='store_true', help='repeat with blinded inputs and controls')
    run(ap.parse_args())
