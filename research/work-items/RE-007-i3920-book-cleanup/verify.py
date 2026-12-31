#!/usr/bin/env python3
"""RE-007 #3920. Inspect post-ThinLTO objects and the authenticated ELF offline."""
import argparse
import json
import re
import struct
import sys
from pathlib import Path

import capstone as cs

sys.path.insert(0, 'tools')
from byte_progress import compare, digest
import unwind_compare_115 as unwind

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
FREE, PANIC, OVERFLOW, UNWRAP, RESUME = 0x64df4a0, 0x64df4c0, 0x64df520, 0x64df830, 0x63f0a50
GOT = {
    0x64e6010: ('grow_one', 0x43bce50), 0x64df498: ('handle_error', 0x141e264),
    0x64df580: ('_rjem_rallocx', 0x635a790), 0x64df588: ('_rjem_realloc', 0x635a7a0),
    0x64df590: ('_rjem_mallocx', 0x63577f0), 0x64df480: ('_rjem_malloc', 0x6355830),
    FREE: ('_rjem_sdallocx', 0x635de30), PANIC: ('panic_in_cleanup', 0x1680cab),
    OVERFLOW: ('panic_const_add_overflow', 0x1681da0), UNWRAP: ('unwrap_failed', 0x1680c10),
}
HASH = b'/hashbrown-0.15.2/src/raw/mod.rs'
BTREE = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'
LOCATIONS = {
    0x647a820: (HASH, 2489, 9), 0x647a910: (HASH, 169, 43),
    0x64459b0: (HASH, 2489, 9), 0x6445938: (HASH, 169, 43),
    0x646ebc0: (BTREE, 600, 48), 0x646ec38: (BTREE, 198, 39),
    0x642fba8: (BTREE, 600, 48), 0x642fc20: (BTREE, 198, 39),
}
# Constructor VA, caller, call site, memcpy call site, empty table, TLS init, index, array.
CASES = {
    'perp': (0x38cca40, 0x3f10940, 0x3f10952, 0x3f1097f, 0x646f048, 0x3f11000, 0x38eea60, 0x38ed080),
    'spot': (0x23e6390, 0x2c53850, 0x2c53c01, 0x2c53c3f, 0x642edb0, 0x26a0430, 0x242cc40, 0x242d670),
}
SYMBOLS = {
    0x38cca40: 'book', 0x3f45b50: 'book_support..Book', 0x43bd550: 'finish_grow',
    0x3f20150: 'Half$u3b$$u20$2', 0x3f45ea0: 'book_support..Half', 0x392cf70: 'BTreeMap',
    0x3d823c0: 'UserCloidTracker', 0x3d958e0: 'IndexMap', 0x392feb0: 'BTreeMap',
    0x458e360: 'VecDeque', 0x452c1b0: 'UserState', 0x4531e40: 'Dropper',
    0x3f267f0: 'IndexMap', 0x3f236d0: 'UserCloidTracker', 0x3f1dab0: 'IndexMap',
    0x3f1df70: 'Slab', 0x3f25f60: 'UserState',
    0x38eea60: 'IndexMap', 0x242cc40: 'IndexMap',
    0x38ed080: 'Half$u3b$$u20$2', 0x242d670: 'Half$u3b$$u20$2',
    0x3f11000: 'get_or_init_slow', 0x26a0430: 'get_or_init_slow', 0x5c9fdb0: 'linux9getrandom',
    0x38f0490: 'Half', 0x24296d0: 'Half',
    0x458ba10: 'VecDeque', 0x24fa0d0: 'VecDeque',
    0x3904420: 'dying_next', 0x392f260: 'BTreeMap', 0x38f4f90: 'DropGuard',
    0x2447830: 'dying_next', 0x2480ed0: 'IntoIter', 0x24b2630: 'Dropper', 0x244a820: 'dying_next',
    0x452da10: 'Level', 0x45330d0: 'Dropper', 0x24ac1a0: 'Level',
}
LINKS = {
    0x3f10940: [0x38cca40, 0x64e6010, 0x64df508, 0x3f45b50, RESUME, PANIC],
    0x43bce50: [0x43bd550, 0x64df498],
    0x43bd550: [0x64df580, 0x64df588, 0x64df590, 0x64df480],
    0x3f45b50: [0x3f20150, FREE, FREE, FREE, 0x3d823c0, FREE, FREE, FREE, 0x392feb0,
                0x458e360, FREE, 0x647a820, 0x647a910, OVERFLOW, 0x647a820, 0x647a910,
                OVERFLOW, FREE, RESUME, 0x3f267f0, 0x3f236d0, PANIC, FREE, 0x3f1dab0,
                0x3d823c0, FREE, 0x3f1df70, 0x3f25f60, RESUME, PANIC, PANIC],
    0x3f20150: [0x392cf70, 0x458ba10, FREE, 0x392cf70, 0x458ba10, FREE, FREE,
                0x3f45ea0, RESUME, PANIC],
    0x392cf70: [0x3904420, FREE, 0x3904420, 0x392f260, FREE, 0x38f4f90, RESUME, PANIC],
    0x3f45ea0: [0x392cf70, 0x458ba10, FREE, FREE, RESUME],
    0x3d823c0: [FREE]*4 + [0x647a820, 0x647a910, OVERFLOW]*2 + [
                FREE, RESUME, FREE, 0x3d958e0, RESUME, PANIC],
    0x3d958e0: [FREE, FREE, 0x647a820, 0x647a910, OVERFLOW, FREE, RESUME],
    0x458e360: [0x452c1b0]*3 + [PANIC, 0x452c1b0, 0x4531e40, RESUME, PANIC, PANIC],
    0x4531e40: [0x452c1b0, 0x452c1b0, RESUME, PANIC],
    0x3f267f0: [FREE, FREE, 0x647a820, 0x647a910, OVERFLOW, FREE, RESUME],
    0x3f236d0: [0x3d823c0, FREE, 0x3d823c0, FREE, RESUME, PANIC],
    0x3f1dab0: [FREE, 0x3d823c0, FREE, 0x647a820, 0x647a910, OVERFLOW,
                0x3f236d0, PANIC, 0x3d823c0, FREE, RESUME, PANIC],
    0x3f1df70: [FREE, FREE],
    0x3f25f60: [0x392feb0, 0x458e360, FREE, FREE, RESUME],
    0x452da10: [0x392f260, FREE, FREE, FREE, RESUME],
    0x45330d0: [FREE, 0x392f260, FREE, 0x452da10, RESUME, PANIC],
    0x38eea60: [FREE, FREE, 0x647a820, 0x647a910, OVERFLOW, FREE, RESUME],
    0x242cc40: [FREE, FREE, 0x64459b0, 0x6445938, OVERFLOW, FREE, RESUME],
    0x38ed080: [0x38f0490, 0x38f0490, RESUME, PANIC],
    0x38f0490: [0x458ba10, FREE, 0x3904420, FREE, 0x3904420, 0x392f260,
                FREE, RESUME, FREE, 0x38f4f90, RESUME, PANIC],
    0x242d670: [0x24fa0d0, FREE, 0x2480ed0, 0x24fa0d0, FREE,
                0x2480ed0, FREE, 0x24296d0, RESUME, PANIC],
    0x24296d0: [0x24fa0d0, FREE, 0x2480ed0, FREE, RESUME],
    0x38f4f90: [0x3904420, FREE, 0x3904420, 0x392f260, FREE, RESUME],
    0x458ba10: [FREE, 0x392f260, FREE, 0x392f260, FREE, 0x452da10, PANIC,
                FREE, 0x452da10, 0x45330d0, RESUME, PANIC, PANIC],
    0x24fa0d0: [0x24ac1a0]*3 + [PANIC, 0x24ac1a0, 0x24b2630, RESUME, PANIC, PANIC],
    0x24b2630: [0x24ac1a0, 0x24ac1a0, RESUME, PANIC],
    0x3904420: [FREE]*4 + [0x646ebc0, UNWRAP, 0x646ec38, UNWRAP],
    0x392f260: [FREE]*4 + [0x646ebc0, UNWRAP],
    0x2447830: [FREE]*4 + [0x642fba8, UNWRAP, 0x642fc20, UNWRAP],
    0x244a820: [FREE]*4 + [0x642fba8, UNWRAP, 0x642fc20, UNWRAP],
    0x24ac1a0: [FREE, 0x2447830, FREE, FREE, RESUME],
    0x2480ed0: [0x244a820, FREE, 0x244a820, FREE, 0x642fba8, UNWRAP],
}
for ctor, _, _, _, table, slow, index, pair in CASES.values():
    LINKS[ctor] = [table, table, -1104, table, table, slow, index, pair, RESUME, PANIC]
    LINKS[slow] = [0x5c9fdb0]


def require(ok, context):
    if not ok:
        raise ValueError(context)


def insns(code, start=0):
    decoded = list(MD.disasm(code, start))
    require(sum(i.size for i in decoded) == len(code), 'incomplete x86 decode')
    return decoded


class Target(unwind.Image):
    def __init__(self):
        data = Path('artifacts/node/115/hl-node').read_bytes()
        require(digest(data) == SHA, 'not Linux x86-64 #115')
        super().__init__(data, unwind.TARGET_NAMES)
        names = [r[0] for r in self._symtab('.dynsym', '.dynstr')]
        self.imports = {}
        for section in ('.rela.plt', '.rela.dyn'):
            s = self.secs[section]
            for p, info, _ in struct.iter_unpack('<QQq', self.read(section, s['address'], s['size'])):
                if info & 0xffffffff in (6, 7):
                    self.imports[p] = (info & 0xffffffff, names[info >> 32])
        stub = next(MD.disasm(self.read('.plt', RESUME, 16), RESUME))
        require(stub.mnemonic == 'jmp' and stub.operands[0].mem.base == cs.x86.X86_REG_RIP, 'resume stub')
        self.resume = RESUME + stub.size + stub.disp
        require(self.imports[self.resume] == (7, '_Unwind_Resume'), 'resume slot')
        require(self.imports[0x64df508] == (6, 'memcpy'), 'memcpy slot')
        for p, (_, destination) in GOT.items():
            require(self.slots[p] == hex(destination) and destination in self.fdes, 'GOT')

    def read(self, section, addr, size):
        s = self.secs[section]
        i = addr - s['address']
        require(0 <= i <= s['size'] - size, (section, hex(addr), size))
        start = s['offset'] + i
        return self.data[start:start+size]

    def code(self, va):
        return self.read('.text', va, self.fdes[va]['end'] - va)

    def caller(self, name):
        ctor, parent, call, copy, *_ = CASES[name]
        seq = {i.address: i for i in insns(self.code(parent), parent)}
        require(seq[call].bytes[0] == 0xe8 and seq[call].operands[0].imm == ctor, 'caller')
        move, transfer = seq[copy-5], seq[copy]
        require(move.mnemonic == 'mov' and move.op_str == 'edx, 0x120' and transfer.mnemonic == 'call'
                and transfer.operands[0].mem.base == cs.x86.X86_REG_RIP
                and copy + transfer.size + transfer.disp == 0x64df508, 'append copy')
        return dict(fde=self.fdes[parent], call=hex(call), memcpy=hex(copy),
                    call_through_copy=self.read('.text', call, copy+6-call).hex())


class Build:
    def __init__(self, path):
        paths = sorted(path.glob('probe.probe.*.rcgu.o'))
        if path.name == 'append':
            paths += sorted(path.glob('probe.book_support.*.rcgu.o'))
        self.objs = [unwind.Object(p.read_bytes()) for p in paths]
        self.funcs, self.data = {}, {}
        for obj in self.objs:
            for names, sec, off, size in obj.functions():
                for name in names:
                    require(name not in self.funcs and off == 0 and size == len(obj.section(sec)),
                            ('STT_FUNC', name))
                    self.funcs[name] = (obj, sec)
            for name, kind, sec, off, size in obj.syms:
                if kind == 1 and sec and obj.text(name).startswith('anon.'):
                    require(obj.text(name) not in self.data, 'data symbol ambiguity')
                    self.data[obj.text(name)] = obj, sec, off
        require(self.objs and ('book' in self.funcs) == (path.name != 'trees'), 'object variant')

    def data_ref(self, obj, sym):
        _, _, sec, off, _ = obj.syms[sym]
        if sec:
            return obj, sec, off
        return self.data[obj.symbol(sym)]

    def location(self, target, obj, symbol, va):
        suffix, line, col = LOCATIONS[va]
        obj, sec, start = self.data_ref(obj, symbol)
        blob = obj.section(sec)[start:start+24]
        kind, sym, add = obj.relocations(sec)[start]
        require(kind == 1, 'file pointer')
        unit, file_sec, f = self.data_ref(obj, sym)
        n, = struct.unpack_from('<Q', blob, 8)
        path = unit.section(file_sec)[f+add:f+add+n]
        require(blob == struct.pack('<QQII', 0, n, line, col), 'source location')
        dst = target.read('.data.rel.ro', va, 24)
        length, = struct.unpack_from('<Q', dst, 8)
        require(dst == struct.pack('<QQII', 0, length, line, col), 'target location')
        ptr = int(target.slots[va], 16)
        other = target.read('.rodata', ptr, length)
        if suffix == HASH:
            require(path == b'./src/node115-risk-spot-hold-reserve/vendor' + HASH
                    and other == b'/home/ubuntu/hl/code_Mainnet/z_vendor' + HASH, 'vendor paths')
        else:
            require(path == other == BTREE, 'sysroot paths')
        return dict(source=path.decode(), target=other.decode(), target_pointer=hex(ptr),
                    line=line, column=col, source_location=blob.hex(), target_location=dst.hex())

    def empty(self, target, obj, symbol, va):
        obj, sec, start = self.data_ref(obj, symbol)
        kind, sym, add = obj.relocations(sec)[start]
        unit, ff, off = self.data_ref(obj, sym)
        require(kind == 1 and obj.section(sec)[start:start+32] == bytes(32)
                and target.read('.data.rel.ro', va, 32) == bytes(32), 'empty hash table')
        require(target.slots[va] == '0x450150'
                and unit.section(ff)[off+add:off+add+16] == target.read('.rodata', 0x450150, 16)
                == b'\xff'*16, 'empty control bytes')
        require(not any(va+i in target.slots or start+i in obj.relocations(sec) for i in range(1, 32)),
                'extra empty-table relocation')


def place(code, start, fields):
    """Resolve validated symbol bases. No operand bytes come from the target."""
    out = bytearray(code)
    for row in fields:
        p, base = row['offset'], row['destination']
        require(code[p:p+4] == bytes(4), 'nonzero RELA field')
        value = base + row['addend'] - start - p
        if row['kind'] == 22:
            require(row['addend'] == -4, 'TLS addend')
            require(out[p-3:p] == b'\x4c\x8b\x25' and base == -1104, 'TLS operand')
            out[p-3:p] = b'\x49\xc7\xc4'  # IE to LE, r12 preserved.
            value = base
        struct.pack_into('<i', out, p, value)
    return bytes(out)


def verify_code(source, target, start, fields):
    require(place(source, start, fields) == target, 'unmatched placed bytes')
    result = compare(source, target, fields)
    require(result['relocation_qualified'], 'unmatched unplaced bytes')
    return result


def must_fail(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError('accepted corruption')


def perturb(data, pos):
    changed = bytearray(data)
    changed[pos] ^= 1
    return bytes(changed)


def controls(source, target, addr, fields, image):
    # Mutate every byte in both directions. Neither side is approved by hash.
    for p in range(len(source)):
        must_fail(verify_code, perturb(source, p), target, addr, fields)
        must_fail(verify_code, source, perturb(target, p), addr, fields)
    for wrong in (target[:-1], target+b'\x00', target[1:]+target[:1]):
        must_fail(verify_code, source, wrong, addr, fields)
    alternatives = (
        (0x38eea60, 0x242cc40, 0x3f267f0), (0x38ed080, 0x242d670, 0x3f20150),
        (0x3f11000, 0x26a0430), (0x647a820, 0x64459b0), (0x647a910, 0x6445938),
        (0x458ba10, 0x24fa0d0), (0x3f45ea0, 0x38f0490, 0x24296d0),
        (0x38cca40, 0x23e6390), (0x64df588, 0x64df580), (0x64df480, 0x64df590),
        (0x2447830, 0x244a820), (0x2480ed0, 0x5252e30), (0x646f048, 0x642edb0),
    )
    redirected = []
    for index, row in enumerate(fields):
        p, destination = row['offset'], row['destination']
        changed = fields.copy()
        changed[index] = dict(row, addend=row['addend']+1)
        must_fail(verify_code, source, target, addr, changed)
        group = next((g for g in alternatives if destination in g), ())
        for sibling in group:
            if sibling == destination:
                continue
            require(sibling in image.fdes or sibling in image.slots, 'invalid alternate target')
            wrong = bytearray(target)
            struct.pack_into('<i', wrong, p, sibling + row['addend'] - addr - p)
            require(compare(source, wrong, fields)['relocation_qualified'], 'control should pass masking')
            must_fail(verify_code, source, wrong, addr, fields)
            redirected.append([p, hex(sibling)])
    return dict(bit_flips=2*len(source), extent_or_shift=3, addend_errors=len(fields), redirects=redirected)


def frames(obj, section, target, addr):
    left, right = obj.frame(section, 0), target.frame(addr)
    status = unwind.cause(left, right)
    if status == 'padding':
        require(left['cfa'] == right['cfa'] + bytes(4), 'trailing DW_CFA_nop')
    else:
        require(status == 'equal', (hex(addr), status))
    require(left['sites'] == right['sites'] and left['filters'] == right['filters'], 'LSDA structure')
    # The normalized records compare the personality, CIE, FDE code range,
    # CFA instruction stream and LSDA after interpreting their pointer fields.
    for key in ('cfa', 'cie', 'lsda'):
        if left[key]:
            altered = dict(left, **{key: perturb(left[key], 0)})
            require(unwind.cause(altered, right) not in ('equal', 'padding'), 'frame mutation')
    lsda = None
    if right['lsda'] is not None:
        tables = [i for i in range(len(obj.sh)) if obj.section_name(i) ==
                  '.gcc_except_table.' + obj.section_name(section).removeprefix('.text.')]
        t, = tables
        lsda = obj.section(t)
        require(not obj.relocations(t) and lsda == target.read('.gcc_except_table', right['lsda_va'], len(lsda)),
                'full exception table')
    return dict(status=status, source=left, target=right, full_lsda=lsda)


def edges(code, base=0):
    result, regs = {}, []
    for i in insns(code, base):
        if i.disp_size == 4 and any(op.type == cs.x86.X86_OP_MEM
                                    and op.mem.base == cs.x86.X86_REG_RIP for op in i.operands):
            result[i.address-base+i.disp_offset] = (i, i.address+i.size+i.disp)
        elif i.mnemonic in ('call', 'jmp'):
            if i.operands[0].type == cs.x86.X86_OP_IMM:
                dst = i.operands[0].imm
                # An unresolved external tail jump has zero displacement.
                if i.mnemonic == 'call' or dst == i.address+i.size or not base <= dst < base+len(code):
                    require(i.imm_size == 4, 'branch width')
                    result[i.address-base+i.imm_offset] = (i, dst)
            elif i.operands[0].type == cs.x86.X86_OP_REG:
                regs.append((i.address-base, i.op_str))
            else:
                raise ValueError('unclassified call')
    return result, regs


def measure(build, target, addr, known, do_controls):
    symbol = known[addr]
    obj, sec = build.funcs[symbol]
    code, native = obj.section(sec), target.code(addr)
    expected = LINKS[addr]
    source_edges, indirect = edges(code)
    relocs = sorted(obj.relocations(sec).items())
    require(len(code) == len(native) and len(expected) == len(relocs)
            and sorted(source_edges) == [p for p, _ in relocs], (hex(addr), len(code), len(native)))
    fields = []
    for (p, (kind, sym, add)), dest in zip(relocs, expected, strict=True):
        name = obj.symbol(sym)
        instruction, raw_destination = source_edges[p]
        require(raw_destination == p+4, 'PC relative field')
        row = dict(offset=p, width=4, kind=kind, symbol=name, addend=add, destination=dest,
                   instruction=hex(addr + instruction.address), mnemonic=instruction.mnemonic)
        require(add == (-4 if p not in (110, 283) or addr not in (0x38cca40, 0x23e6390) else 12),
                'RELA addend')
        if dest in GOT:
            token, ref = GOT[dest]
            require(kind == 9 and (token == name if token.startswith('_rjem_') else token in name),
                    'GOT symbol')
            row['got_destination'] = hex(ref)
            if dest == 0x64e6010:
                require(known.setdefault(ref, name) == name, 'grow_one symbol')
                child, index = build.funcs[name]
                row.update(child_source_length=len(child.section(index)), child_target_length=len(target.code(ref)))
        elif dest == 0x64df508:
            require(kind == 9 and name == 'memcpy' and instruction.mnemonic == 'call', 'copy import')
        elif dest == RESUME:
            require(kind == 4 and name == '_Unwind_Resume', 'resume')
            row['import_slot'] = hex(target.resume)
        elif dest in LOCATIONS:
            require(kind == 2 and instruction.mnemonic == 'lea', 'location address')
            row['location'] = build.location(target, obj, sym, dest)
        elif dest in (0x646f048, 0x642edb0):
            require(kind == 2, 'empty PC32')
            build.empty(target, obj, sym, dest)
            row['control_group'] = '0x450150'
        elif dest == -1104:
            require(kind == 22 and 'RandomState3new4KEYS' in name, 'TLS reference')
            row['relaxation'] = 'gottpoff-ie-le'
        else:
            branch = 'jmp' if (addr, dest) in {
                (0x3f45b50, 0x392feb0), (0x3f25f60, 0x392feb0), (0x3f45ea0, 0x392cf70)
            } else 'call'
            require(kind == 4 and instruction.mnemonic == branch and SYMBOLS[dest] in name,
                    ('callee', hex(addr), hex(dest), name))
            require(dest in target.fdes and known.setdefault(dest, name) == name, 'callee inconsistency')
            if dest != 0x5c9fdb0:
                child, index = build.funcs[name]
                row.update(child_source_length=len(child.section(index)), child_target_length=len(target.code(dest)))
        fields.append(row)
    metrics = verify_code(code, native, addr, fields)
    # Relocated and original instruction boundaries must coincide.
    ins = insns(native, addr)
    require([i.address-addr for i in ins] == [i.address for i in insns(code)], 'instruction boundaries')
    native_edges, native_registers = edges(native, addr)
    placed = {p: dst for p, (_, dst) in native_edges.items()}
    expected_edges = {row['offset']: row['destination'] + row['addend'] + 4
                      for row in fields if row['kind'] != 22}
    require(placed == expected_edges and native_registers == indirect, 'decoded native destinations')
    # Calls through callee-saved registers must use the last write, a load
    # from the sdallocx GOT slot. No other register call is expected.
    for at, reg in indirect:
        writer = next(i for i in reversed(ins) if i.address < addr+at
                      and reg in [i.reg_name(r) for r in i.regs_access()[1]])
        require(writer.mnemonic == 'mov' and writer.address + writer.size + writer.disp == FREE
                and writer.operands[-1].mem.base == cs.x86.X86_REG_RIP, 'indirect deallocation')
    record = dict(start=addr, end=addr+len(code), symbol=symbol, fde=target.fdes[addr],
                  source_hex=code.hex(), source_sha256=digest(code),
                  target_hex=native.hex(), target_sha256=digest(native), metrics=metrics,
                  relocations=fields, register_calls=indirect, frames=frames(obj, sec, target, addr))
    if do_controls:
        record['controls'] = controls(code, native, addr, fields, target)
    return record


def negative(target, path, variant, stop, expected):
    build = Build(path)
    va = CASES[variant][0]
    known = {va: 'book'}
    # A successful constructor comparison alone cannot detect this error.
    measure(build, target, va, known, False)
    if stop == 0x38f0490:
        measure(build, target, 0x38ed080, known, False)
    obj, sec = build.funcs[known[stop]]
    source = obj.section(sec)
    require(len(source) == expected != len(target.code(stop)), 'control extent')
    must_fail(verify_code, source, target.code(stop), stop, [])
    return dict(accepted_parent=hex(va), failed_child=hex(stop), symbol=known[stop],
                source_length=len(source), target_length=len(target.code(stop)),
                source_hex=source.hex(), source_sha256=digest(source),
                target_sha256=digest(target.code(stop)))


def selected(target, root, variant, do_controls):
    build = Build(root / variant)
    if variant == 'append':
        known = {0x3f10940: 'push'}
        expected = {
            0x38ed080: (254, 78), 0x3904420: (958, 938), 0x392f260: (849, 849),
            0x392feb0: (311, 203), 0x452c1b0: (174, 176),
        }
    else:
        known = {CASES[variant][0]: 'book'}
        expected = {} if variant == 'perp' else {0x2480ed0: (1257, 1030), 0x24ac1a0: (210, 243)}
    rows, gaps = {}, {}
    while pending := [v for v in known if v not in rows and v not in gaps and v != 0x5c9fdb0]:
        for addr in pending:
            require(addr in LINKS or addr in expected, ('unreviewed edge', hex(addr)))
            unit, sec = build.funcs[known[addr]]
            body = unit.section(sec)
            if addr in expected:
                lengths = len(body), len(target.code(addr))
                require(lengths == expected[addr], ('unexpected helper extent', hex(addr), lengths))
                gaps[addr] = dict(start=addr, symbol=known[addr], source_length=lengths[0],
                                  target_length=lengths[1], source_sha256=digest(body),
                                  target_sha256=digest(target.code(addr)), source_hex=body.hex(),
                                  target_hex=target.code(addr).hex())
                if lengths[0] == lengths[1]:
                    fields = [dict(offset=p, width=4, kind=k, addend=a, symbol=unit.symbol(n))
                              for p, (k,n,a) in sorted(unit.relocations(sec).items())]
                    mismatch = compare(body, target.code(addr), fields)
                    require(not mismatch['relocation_qualified'], 'negative comparison')
                    gaps[addr].update(metrics=mismatch, relocations=fields)
            else:
                rows[addr] = measure(build, target, addr, known, do_controls)
    require(set(gaps) == set(expected), 'unvisited gap')
    require(len(rows) == {'perp':11, 'spot':7, 'append':23}[variant], ('comparison scope', len(rows)))
    if variant == 'append':
        require(known[0x38cca40] == 'book' and known[0x38ed080] == known[0x3f20150]
                and known[0x38eea60] == known[0x3f267f0], 'append symbol cross-check')
    return dict(caller=target.caller(variant) if variant in CASES else None,
                rows=list(rows.values()), gaps=list(gaps.values()))


def probe_trees(target, path, gaps, do_controls):
    build = Build(path/'trees')
    # The tree-only build must use the precise monomorphizations named by
    # the two spot callers. Ignore only LLVM's local-symbol promotion suffix.
    def original(name):
        return re.sub(r'\.llvm\.\d+$', '', name)
    known = {}
    for gap in gaps:
        name, = [n for n in build.funcs if original(n) == original(gap['symbol'])]
        known[gap['start']] = name
    rows = []
    for addr in (0x2480ed0, 0x24ac1a0, 0x244a820, 0x2447830):
        rows.append(measure(build, target, addr, known, do_controls))
    require(known[0x244a820] != known[0x2447830], 'different iterator instances')
    return dict(rows=rows)


def output(root, trial, target):
    report = {}
    unique = {}
    for variant in (*CASES, 'trees', 'append'):
        print('Profile', variant)
        if variant == 'trees':
            case = probe_trees(target, root, report['spot']['gaps'], True)
            replay = probe_trees(target, trial, report['spot']['gaps'], False)
        else:
            case = selected(target, root, variant, True)
            replay = selected(target, trial, variant, False)
        for row, other in zip(case['rows'], replay['rows'], strict=True):
            require({k:v for k,v in row.items() if k != 'controls'} == other, 'build drift')
            previous = unique.setdefault(row['start'], row)
            require(all(row[k] == previous[k] for k in ('source_hex', 'target_hex', 'metrics')),
                    'inconsistent repeated FDE')
            m, c = row['metrics'], row['controls']
            label = '' if row is previous else ' (repeat)'
            print(f"{row['start']:#x}{label} raw {m['raw_equal_bytes']}/{m['bytes']}"
                  f" non-field {m['equal_non_relocation_bytes']}/{m['non_relocation_bytes']}"
                  f" RELA {len(row['relocations'])} frames {row['frames']['status']}"
                  f" rejected flips {c['bit_flips']} redirects {len(c['redirects'])}")
        require(case.get('gaps') == replay.get('gaps') and case.get('caller') == replay.get('caller'), 'replay drift')
        for gap in case.get('gaps', []):
            problem = f"{gap['source_length']}/{gap['target_length']} bytes"
            if 'metrics' in gap:
                problem += f", {len(gap['metrics']['non_relocation_difference_offsets'])} non-field differences"
            print(f"{gap['start']:#x} rejected helper {problem}")
        report[variant] = case
    report['negative'] = {
        'short_queue': negative(target, root/'short', 'perp', 0x38f0490, 447),
        'default_inlining': negative(target, root/'lower', 'spot', 0x242d670, 78),
    }
    for name, ctrl in report['negative'].items():
        print(name, 'constructor matched, rejected', ctrl['failed_child'],
              f"{ctrl['source_length']}/{ctrl['target_length']}")
    all_rows = list(unique.values())
    require(len(all_rows) == 38, ('distinct FDEs', len(all_rows)))
    metrics = [r['metrics'] for r in all_rows]
    totals = {k:sum(m[k] for m in metrics) for k in (
        'raw_equal', 'raw_equal_bytes', 'bytes', 'non_relocation_bytes',
        'equal_non_relocation_bytes', 'relocation_bytes', 'relocation_qualified')}
    totals.update(windows=len(metrics), rela_fields=sum(len(r['relocations']) for r in all_rows),
                  bit_flips=sum(r['controls']['bit_flips'] for r in all_rows),
                  addend_errors=sum(r['controls']['addend_errors'] for r in all_rows),
                  extent_or_shift=sum(r['controls']['extent_or_shift'] for r in all_rows),
                  redirects=sum(len(r['controls']['redirects']) for r in all_rows))
    totals.update(complete_tables=sum(r['frames']['full_lsda'] is not None for r in all_rows),
                  frame_mutations=sum(bool(r['frames']['source'][k]) for r in all_rows
                                      for k in ('cfa', 'cie', 'lsda')),
                  register_calls=sum(len(r['register_calls']) for r in all_rows))
    print('Distinct FDEs across four profiles', json.dumps(totals, sort_keys=True))
    report.update(totals=totals, target_sha256=SHA)
    paths = [
        'tools/byte_progress.py',
        'tools/unwind_compare_115.py',
        'tools/elf_index.py',
        'tools/fde_extents.py',
        'tools/reproduce.py',
        'src/node115-base/src/l1_map.rs',
        'research/work-items/RE-001-node115-l1map-sampler/jem.rs',
        'research/work-items/RE-001-node115-fam-a-type-drop-glue/harness/a/src/lib.rs',
        'research/work-items/RE-007-i3920-book-cleanup/verify.py',
        'research/work-items/RE-007-i3920-book-cleanup/model.rs',
        'research/work-items/RE-007-i3920-book-cleanup/caller.rs',
        'research/work-items/RE-007-i3920-book-cleanup/entries.rs',
        'research/work-items/RE-007-i3920-book-cleanup/jem.rs',
        'research/work-items/RE-007-i3920-book-cleanup/build.sh',
    ]
    for vendor in ['hashbrown-0.15.2','indexmap-2.7.1','equivalent-1.0.3']:
        src = Path('src/node115-risk-spot-hold-reserve/vendor')/vendor/'src'
        paths.extend(str(p) for p in sorted(src.rglob('*.rs')))
    report['inputs'] = {p:digest(Path(p).read_bytes()) for p in paths}
    return (json.dumps(report, indent=2, default=bytes.hex, sort_keys=True)+'\n').encode()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(args.first.resolve() != args.second.resolve(), 'distinct build directories')
    print(HERE.name, 'Linux x86-64 node #115', SHA)
    report = output(args.first, args.second, Target())
    path = HERE/'records.json'
    if args.write:
        path.write_bytes(report)
    require(path.read_bytes() == report, 'records differ')
    print(path.name, digest(report))
