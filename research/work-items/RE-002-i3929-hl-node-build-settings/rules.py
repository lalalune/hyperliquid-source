"""Thread-local references and constant extents for the linked-body comparison.

Code names a thread-local object by a constant offset from the thread pointer: `%fs:-0x458`, or an immediate
or displacement added to `%fs:0`. The offset depends on the size and order of all thread-local data of the
program, so equal code has other bytes there, and linked_bodies.py (which masks only RIP-relative and direct
call fields) calls such a pair different. match() below is that tool's match with one more kind of field:

  field      a 4-byte immediate or displacement of ours whose value names a byte of one of our TLS symbols, where
             the function works with the thread pointer (see decode)
  same       both values are equal and the field is not itself an %fs displacement (then it is a plain number), or
             both name the same byte of corresponding objects: over the size of our symbol, the same section kind
             (.tdata or .tbss), the same relocation slots and the same initial bytes; and
  one to one an object of ours corresponds to a single address of #115 and the reverse. The survivors of the
             first pass vote: an object keeps the #115 address named by the most of our functions.

Four rules for data. resolve.py ends an object at the next address that our file references, which can be too far:

  symbol     a constant or writable object ends at the size of its .symtab object, when our file has one
  read       an instruction that loads or compares %rip-relative memory reads its operand's width and no more
  C string   in C and C++ functions, a printable string whose address is taken ends at its NUL
  table      a table of offsets to strings is compared by the strings, not by the offsets

Everything else is unchanged and comes from resolve.py.
"""
import bisect
import collections
import struct


def segment(elf):
    """(address, file size, memory size rounded up to the alignment) of PT_TLS."""
    phoff, = struct.unpack_from('<Q', elf.data, 32)
    size, count = struct.unpack_from('<HH', elf.data, 54)
    for i in range(count):
        kind, _, _, va, _, filesz, memsz, align = struct.unpack_from('<IIQQQQQQ', elf.data, phoff + i * size)
        if kind == 7:
            return va, filesz, (memsz + align - 1) // align * align
    raise ValueError('no PT_TLS')


def objects(elf):
    """Sorted [(offset from the thread pointer, size, name)] of the sized TLS symbols."""
    _, _, top = segment(elf)
    _, off, span = elf.sections['.symtab']
    _, strings, _ = elf.sections['.strtab']
    found = {}
    for at in range(off, off + span, 24):
        name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', elf.data, at)
        if info & 15 == 6 and shndx and size:
            found[value - top] = max(found.get(value - top, (0, '')), (size, elf.cstr(strings + name)))
    return [(a, *found[a]) for a in sorted(found)]


def owner(table, offset):
    """The object of `table` that holds the byte at `offset`, or None."""
    i = bisect.bisect_right(table, (offset, 1 << 62, '')) - 1
    if i >= 0 and offset < table[i][0] + table[i][1]:
        return table[i]
    return None


MOVES = ('mov', 'movabs', 'add')


def decode(md, code, start, table):
    """(operand fields, their read sizes, TLS fields) of one function of ours, in one pass.

    The operand fields are those of linked_bodies.operands. A read size is the width of the memory operand that a
    RIP-relative field addresses, or None when the instruction only takes the address (lea) or is a call or jump.

    The TLS fields are [(offset, is an %fs displacement)] for the values that name one of our TLS objects. Counted: a
    displacement of an %fs operand; and, in a function that reads the thread pointer (%fs:0) or addresses %fs through
    a register, an immediate moved or added to a register and a displacement from one other than %rsp and %rbp.
    The stack protector's %fs:0x28 does not make a function one of these.
    """
    from capstone import CS_GRP_CALL, CS_GRP_JUMP, x86
    operand, reads, thread, uses, end = [], [], [], False, 0
    frame = {x86.X86_REG_RSP, x86.X86_REG_RBP}

    def named(at):
        return owner(table, struct.unpack_from('<i', code, at)[0]) is not None
    for ins in md.disasm(code, start):
        at = ins.address - start
        end = at + ins.size
        ops = ins.operands
        memory = next((o for o in ops if o.type == x86.X86_OP_MEM), None)
        jump = ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP)
        if memory is not None and memory.mem.base == x86.X86_REG_RIP and ins.disp_offset and ins.modrm & 0xc7 == 5:
            operand.append((at + ins.disp_offset, end))
            reads.append(None if jump or ins.mnemonic == 'lea' else memory.size)
        elif jump and ops[0].type == x86.X86_OP_IMM and ins.imm_size == 4 and not start <= ops[0].imm < start + len(code):
            operand.append((at + ins.imm_offset, end))
            reads.append(None)
        elif memory is not None:
            mem = memory.mem
            direct = mem.segment == x86.X86_REG_FS
            uses |= direct and bool(mem.base or mem.index or not mem.disp)
            if ins.disp_offset and ins.disp_size == 4 and mem.base not in frame and named(at + ins.disp_offset):
                thread.append((at + ins.disp_offset, direct))
        if ins.imm_offset and ins.imm_size == 4 and ins.mnemonic in MOVES and ops[0].type == x86.X86_OP_REG \
                and named(at + ins.imm_offset):
            thread.append((at + ins.imm_offset, False))
    if end != len(code):
        raise ValueError(f'undecoded bytes at {start + end:#x}')
    return operand, reads, [(at, direct) for at, direct in thread if direct or uses]


def c_string(elf, va):
    """The printable NUL-terminated string at va with its NUL, or None."""
    end = elf.data.find(b'\0', elf.sections['.rodata'][1] + va - elf.sections['.rodata'][0])
    text = elf.data[elf.sections['.rodata'][1] + va - elf.sections['.rodata'][0]:end + 1]
    return text if len(text) > 1 and all(32 <= c < 127 or c in b'\t\n\r' for c in text[:-1]) else None


def extents(lb, elf):
    """Make resolve.py's constant and object extents end at the size of the .symtab object that starts at the address."""
    sizes = {}
    if '.symtab' in elf.sections:
        _, off, span = elf.sections['.symtab']
        for at in range(off, off + span, 24):
            _, info, _, _, value, size = struct.unpack_from('<IBBHQQ', elf.data, at)
            if info & 15 == 1 and size:
                sizes[value] = max(size, sizes.get(value, 0))
    elf._object_sizes = sizes
    if not hasattr(lb.resolve, 'reference_extent'):
        lb.resolve.reference_extent = lb.resolve.constant_extent, lb.resolve.data_extent

        def bounded(original):
            def extent(tool, one, va):
                size = original(tool, one, va)
                return min(size, one.__dict__.get('_object_sizes', {}).get(va, size))
            return extent
        lb.resolve.constant_extent, lb.resolve.data_extent = map(bounded, lb.resolve.reference_extent)


def string_table(lb, ours, va, target, vb):
    """Whether both addresses hold a table of 4-byte offsets, relative to the table, to equal .rodata constants.

    LLVM turns a switch that selects a string into such a table. A constant of ours ends at the next address that the
    table or our file names.
    """
    size = lb.resolve.constant_extent(lb, ours, va)
    if size < 8 or size % 4:
        return False
    a = [va + step for step, in struct.iter_unpack('<i', ours.bytes_at(va, size))]
    b = [vb + step for step, in struct.iter_unpack('<i', target.bytes_at(vb, size))]
    if len(b) != len(a) or any(ours.section_of(x) != '.rodata' for x in a) or any(target.section_of(x) != '.rodata' for x in b):
        return False
    for x, y in zip(a, b):
        ends = [e for e in a if e > x] + [x + lb.resolve.constant_extent(lb, ours, x)]
        n = min(ends) - x
        if ours.bytes_at(x, n) != target.bytes_at(y, n):
            return False
    return True


def content(elf, offset, size):
    """(.tdata or .tbss, relocation offsets, bytes outside them) of a range of the TLS image, or None."""
    va, filesz, top = segment(elf)
    begin = offset + top
    if begin < 0 or begin + size > top:
        return None
    if begin >= filesz:
        return '.tbss', (), b''
    if begin + size > filesz:
        return None
    addr, off, _ = elf.sections['.tdata']
    data = bytearray(elf.data[off + va + begin - addr:off + va + begin - addr + size])
    slots = tuple(w - va - begin for w in sorted(elf.slot) if va + begin <= w < va + begin + size)
    for k in slots:
        data[k:k + 8] = bytes(len(data[k:k + 8]))
    return '.tdata', slots, bytes(data)


def match(lb, ours, target):
    """(equal outside operands, direct, transitive, operand fields, TLS fields, TLS object map).

    direct      every reference of the pair names equal data or a function that is equal outside operands
    transitive  as lb.match: every such function must itself be a transitive pair
    """
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ours.__dict__.pop('_objects_failed', None)
    extents(lb, ours)
    table, symbols = objects(ours), ours.symbols()
    by_length = collections.defaultdict(list)
    for start, size in target.fdes.items():
        by_length[size].append(start)
    operand, reads, thread, first = {}, {}, {}, {}
    for a in sorted(ours.fdes):
        code = ours.body(a)
        operand[a], reads[a], thread[a] = decode(md, code, a, table)
        mask = operand[a] + [(at, None) for at, _ in thread[a]]
        want = lb.masked(code, mask)
        hits = {b for b in by_length[len(code)] if lb.masked(target.body(b), mask) == want}
        if hits:
            first[a] = hits
    memo = {}

    def names(a, b):
        """[(our object, #115 address of its first byte)] of the pair's TLS fields, or None when one differs."""
        out = []
        x, y = ours.body(a), target.body(b)
        for at, direct in thread[a]:
            va, vb = struct.unpack_from('<i', x, at)[0], struct.unpack_from('<i', y, at)[0]
            if va == vb and not direct:
                continue
            base, size, _ = owner(table, va)
            key = base, vb - (va - base)
            if key not in memo:
                memo[key] = content(ours, base, size) == content(target, key[1], size) is not None
            if not memo[key]:
                return None
            out.append(key)
        return out
    refs, tls = {}, {}
    pairs = {}

    def same_constant(a, va, b, vb, size):
        if ours.section_of(va) == target.section_of(vb) == '.rodata':
            if size:
                return ours.bytes_at(va, size) == target.bytes_at(vb, size)
            if not symbols.get(a, '_R').startswith(('_R', '_ZN')) and not lb.jump_table(ours, a, va):
                text = c_string(ours, va)
                if text is not None and target.bytes_at(vb, len(text)) == text:
                    return True
            return lb.same_constant(ours, a, va, target, b, vb) or string_table(lb, ours, va, target, vb)
        return lb.same_constant(ours, a, va, target, b, vb)
    for a, hits in first.items():
        for b in hits:
            found = names(a, b)
            if found is None:
                continue
            places = []
            for at, end in operand[a]:
                places.append((a + end + struct.unpack_from('<i', ours.body(a), at)[0],
                               b + end + struct.unpack_from('<i', target.body(b), at)[0]))
            named = [(ours.names(x), target.names(y)) for x, y in places]
            if all(x[0] != 'data' or y[0] != 'data' or x[1] != y[1] or same_constant(a, va, b, vb, size)
                   for (x, y), (va, vb), size in zip(named, places, reads[a])):
                pairs.setdefault(a, set()).add(b)
                refs[a, b], tls[a, b] = named, found

    def settle():
        changed = True
        while changed:
            changed = False
            for a in list(pairs):
                keep = {b for b in pairs[a] if all(lb.same_reference(x, y, pairs) for x, y in refs[a, b])}
                if keep != pairs[a]:
                    changed = True
                    pairs[a] = keep
                    if not keep:
                        del pairs[a]
    direct = {}
    for a in pairs:
        keep = {b for b in pairs[a] if all(lb.same_reference(x, y, first) for x, y in refs[a, b])}
        if keep:
            direct[a] = keep
    ours.__dict__.pop('_objects_failed', None)
    settle()
    votes = collections.Counter(key for a in pairs for key in {k for b in pairs[a] for k in tls[a, b]})
    chosen, taken = {}, set()
    for (base, other), count in sorted(votes.items(), key=lambda v: (-v[1], v[0])):
        if base not in chosen and other not in taken:
            chosen[base] = other
            taken.add(other)
    for a in list(pairs):
        pairs[a] = {b for b in pairs[a] if all(chosen.get(base) == other for base, other in tls[a, b])}
        if not pairs[a]:
            del pairs[a]
    ours.__dict__.pop('_objects_failed', None)
    settle()
    used = {}
    for base, size, name in table:
        if base in chosen:
            rivals = sorted((-n, o) for (b, o), n in votes.items() if b == base)
            used[base] = {'name': name, 'size': size, 'ours': base, 'node115': chosen[base], 'functions': -rivals[0][0] if rivals[0][1] == chosen[base] else votes[base, chosen[base]],
                          'other_candidates': len(rivals) - 1}
    return first, direct, pairs, operand, thread, used
