#!/usr/bin/env python3
"""Code-address resolution for linked_bodies.py that passes its self-match control on builds that link C++.

RE-002-node115-integrated-node-linked-bodies/linked_bodies.py names a code address that is not an FDE
start 'unresolved', and its same_reference rejects every 'unresolved' pair, even in a file compared
with itself. Builds of src/hl-node that link librocksdb reach two such kinds of address:

  inside   an address inside another FDE: GCC hot/cold fragment jumps, landing in the middle of a body
  fdeless  an address in .text outside every FDE: libgcc helpers such as __popcountdi2

install(lb) resolves them as

  ('inside', host, offset)  same when the two hosts are a surviving pair and the offsets are equal
  ('fdeless', elf, address) same when the bytes at both addresses are equal over the extent of the
                            .symtab symbol at either address (the stripped #115 file has none, so our
                            symbol supplies it): its st_size, or for a symbol without a size (zstd's
                            hand-written HUF_decompress4X*_fast_asm_loop) the distance to the next
                            symbol or FDE start; no symbol at the address -> different

Every other kind keeps the original rule.

With constants='full', a .rodata operand that is not a jump table must also agree over its whole extent,
not only its first 4 bytes: from the address to the next .rodata address that our file references (a
RIP-relative operand of any FDE body or a RELATIVE relocation), at least 4 and at most CAP bytes, except
for a short constant: when that next address is n < 4 bytes away in ours and #115 also references the
address n bytes after its own operand, both literals end there and only those n bytes are compared (a
3-byte field name such as "dex" is followed by an unrelated literal whose first byte depends on the
string pool order). A constant is also bounded by #115's own next referenced .rodata address, at m bytes,
when 4 <= m < n (our extent), our bytes before m are not all zero and our bytes from m to n are all zero:
alignment padding after a literal that #115 lays out more tightly ("[...]" followed by 5 zero bytes in
ours, 3 in #115). Only the m bytes are then compared. These two exceptions are the only places where the
rule is looser than the full extent of ours, and both need a boundary in each file. constants='short'
keeps the short exception without the padding one (the round-5 rule); constants='full4' keeps the 4-byte
floor for every constant and no exception; constants='prefix' keeps the original 4-byte rule.

With data='relocs', an address in .data.rel.ro or .data (directly or through a .got slot) is named
('object', elf, va). Two objects correspond when, over the extent of ours (to the next such address our
file references or names by a .symtab symbol, at most CAP bytes), their relocation slots sit at the same
offsets with the same types, the bytes outside the slots are equal, symbolic slots name the same symbol
and addend, and RELATIVE slots name corresponding destinations (function pair, inside/fdeless code,
equal .rodata constant, or a corresponding object; cycles are assumed to correspond). .bss keeps the
section rule. data='section' keeps the original rule for all of them.

With got='compare', a .got slot that holds an address stays distinct from that address. An operand that
names a slot corresponds only to an operand that names a slot (a load of a slot and a load of the
object itself have the same masked bytes), and a slot whose RELATIVE addend lands in .rodata is compared
as that constant, under the constant rule above. got='ignore' keeps the original treatment: the slot counts
as its destination, and a constant reached through one is compared by section name only. Function
destinations are not checked for the mix: a direct reference to code is a call, a jump or a lea, whose
opcodes differ from those that read a slot.

The imported module is patched in place; linked_bodies.py and its records.json stay unchanged. Like the
original rules, these only keep or remove pairs.
"""
import bisect
import struct

CAP = 4096
DATA = ('.data.rel.ro', '.data')  # sections with file contents that objects referenced from code live in


def fde_host(elf, va):
    starts = elf.__dict__.get('_fde_starts')
    if starts is None:
        starts = elf._fde_starts = sorted(elf.fdes)
    i = bisect.bisect_right(starts, va) - 1
    if i >= 0 and va < starts[i] + elf.fdes[starts[i]]:
        return starts[i]
    return None


def sized_symbols(elf):
    """st_value -> extent of FUNC and NOTYPE .symtab symbols; {} for a stripped file.

    The extent is st_size, or for a symbol without a size the distance to the next symbol or FDE start.
    """
    sizes = elf.__dict__.get('_sized')
    if sizes is None:
        sizes = elf._sized = {}
        if '.symtab' in elf.sections:
            _, off, size = elf.sections['.symtab']
            found = {}
            for at in range(off, off + size, 24):
                _, info, _, shndx, value, span = struct.unpack_from('<IBBHQQ', elf.data, at)
                if info & 15 in (0, 2) and shndx and value:
                    found[value] = max(found.get(value, 0), span)
            bounds = sorted(set(found) | set(elf.fdes))
            for value, span in found.items():
                if not span:
                    i = bisect.bisect_right(bounds, value)
                    span = bounds[i] - value if i < len(bounds) else 0
                if span:
                    sizes[value] = span
    return sizes


def symbol_starts(elf):
    """st_value of every .symtab symbol that is not a section or file symbol; empty for a stripped file."""
    found = set()
    if '.symtab' in elf.sections:
        _, off, size = elf.sections['.symtab']
        for at in range(off, off + size, 24):
            _, info, _, shndx, value, _ = struct.unpack_from('<IBBHQQ', elf.data, at)
            if info & 15 not in (3, 4) and shndx and value:
                found.add(value)
    return found


def operand_targets(lb, elf):
    """Every address named by a masked operand of an FDE body of elf, or by a RELATIVE relocation."""
    found = elf.__dict__.get('_operand_targets')
    if found is None:
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        found = {value for kind, value in elf.slot.values() if kind == 'address'}
        for start in elf.fdes:
            body = elf.body(start)
            try:
                fields = lb.operands(md, body, start)
            except ValueError:
                continue
            for at, end in fields:
                found.add(start + end + struct.unpack_from('<i', body, at)[0])
        elf._operand_targets = found
    return found


def rodata_bounds(lb, elf):
    """Sorted .rodata addresses that elf references, plus the end of .rodata."""
    bounds = elf.__dict__.get('_rodata_bounds')
    if bounds is None:
        found = {va for va in operand_targets(lb, elf) if elf.section_of(va) == '.rodata'}
        addr, _, size = elf.sections['.rodata']
        bounds = elf._rodata_bounds = sorted(found | {addr + size})
    return bounds


def relocations(elf):
    """where -> (type, symbol name or None, addend) for every dynamic relocation of elf."""
    found = elf.__dict__.get('_relocations')
    if found is None:
        found = elf._relocations = {}
        _, sym, _ = elf.sections['.dynsym']
        _, strings, _ = elf.sections['.dynstr']
        for table in ('.rela.dyn', '.rela.plt'):
            if table not in elf.sections:
                continue
            _, off, size = elf.sections[table]
            for at in range(off, off + size, 24):
                where, info, addend = struct.unpack_from('<QQq', elf.data, at)
                name = None
                if info >> 32:
                    index, = struct.unpack_from('<I', elf.data, sym + (info >> 32) * 24)
                    name = elf.cstr(strings + index)
                found[where] = (info & 0xffffffff, name, addend)
        elf._relocation_starts = sorted(found)
    return found


def data_bounds(lb, elf):
    """Sorted addresses in DATA sections that elf references or names by a symbol, plus each section end."""
    bounds = elf.__dict__.get('_data_bounds')
    if bounds is None:
        found = {va for va in operand_targets(lb, elf) if elf.section_of(va) in DATA}
        found |= {va for va in symbol_starts(elf) if elf.section_of(va) in DATA}
        for name in DATA:
            if name in elf.sections:
                addr, _, size = elf.sections[name]
                found.add(addr + size)
        bounds = elf._data_bounds = sorted(found)
    return bounds


def data_extent(lb, elf, va):
    bounds = data_bounds(lb, elf)
    i = bisect.bisect_right(bounds, va)
    return min(bounds[i] - va, CAP)


def object_layout(lb, ours, va, target, vb):
    """Relocation-free comparison of the object at va in ours with vb in target.

    None when the section, the bytes outside relocation slots, the slot offsets or the slot kinds differ;
    otherwise [(offset, our slot, target slot)] for the slots whose destinations still have to correspond.
    """
    memo = ours.__dict__.setdefault('_layouts', {}).setdefault(target, {})
    key = (va, vb)
    if key not in memo:
        memo[key] = layout = None
        section = ours.section_of(va)
        size = data_extent(lb, ours, va)
        if target.section_of(vb) == section and target.section_of(vb + size - 1) == section:
            ra, rb = relocations(ours), relocations(target)
            sa = [w - va for w in slots_in(ours, va, size)]
            sb = [w - vb for w in slots_in(target, vb, size)]
            if sa == sb:
                a, b = bytearray(ours.bytes_at(va, size)), bytearray(target.bytes_at(vb, size))
                for k in sa:
                    a[k:k + 8] = b[k:k + 8] = bytes(len(a[k:k + 8]))
                if a == b and all(ra[va + k][0] == rb[vb + k][0] for k in sa):
                    layout = [(k, ra[va + k], rb[vb + k]) for k in sa]
                    memo[key] = layout
    return memo[key]


def slots_in(elf, va, size):
    relocations(elf)
    starts = elf._relocation_starts
    return starts[bisect.bisect_left(starts, va):bisect.bisect_left(starts, va + size)]


def constant_extent(lb, elf, va):
    bounds = rodata_bounds(lb, elf)
    i = bisect.bisect_right(bounds, va)
    return max(4, min(bounds[i] - va, CAP))


def short_extent(lb, ours, va, target, vb):
    """n when the constant at va ends n < 4 bytes later in ours and #115 references vb + n too, else None."""
    bounds = rodata_bounds(lb, ours)
    n = bounds[bisect.bisect_right(bounds, va)] - va
    if n >= 4:
        return None
    ends = target.__dict__.get('_rodata_bound_set')
    if ends is None:
        ends = target._rodata_bound_set = set(rodata_bounds(lb, target))
    return n if vb + n in ends else None


def got_target(elf, va):
    """The address that the .got slot at va holds, or None when va is not such a slot."""
    if elf.section_of(va) == '.got' and va in elf.slot and elf.slot[va][0] == 'address':
        return elf.slot[va][1]
    return None


def padded_extent(lb, ours, va, target, vb, n):
    """m when #115's next referenced .rodata address is 4 <= m < n bytes after vb and our n-byte extent
    holds a nonzero byte before m and only zero bytes from m on; else None."""
    bounds = rodata_bounds(lb, target)
    m = bounds[bisect.bisect_right(bounds, vb)] - vb
    if not 4 <= m < n:
        return None
    ext = ours.bytes_at(va, n)
    return m if any(ext[:m]) and not any(ext[m:]) else None


def same_rodata(lb, ours, va, target, vb, constants):
    """The .rodata constant rule for a non-jump-table operand or an object slot (constants != 'prefix')."""
    n = short_extent(lb, ours, va, target, vb) if constants in ('full', 'short') else None
    if n is None:
        n = constant_extent(lb, ours, va)
        if constants == 'full':
            n = padded_extent(lb, ours, va, target, vb, n) or n
    return ours.bytes_at(va, n) == target.bytes_at(vb, n)


def install(lb, constants='full', data='relocs', got='compare'):
    if (constants not in ('full', 'short', 'full4', 'prefix') or data not in ('relocs', 'section')
            or got not in ('compare', 'ignore')):
        raise ValueError((constants, data, got))
    original_names, original_same, original_constant = lb.Elf.names, lb.same_reference, lb.same_constant
    original_match = lb.match

    def names(self, va):
        found = original_names(self, va)
        if found[0] == 'object':        # va is a .got slot: the original recursed into its destination
            return (*found, 'got')
        if found[0] == 'data' and data == 'relocs' and found[1] in DATA:
            return ('object', self, va)
        if found[0] != 'unresolved':
            return found
        host = fde_host(self, va)
        if host is not None:
            return ('inside', host, va - host)
        if self.section_of(va) == '.text':
            return ('fdeless', self, va)
        return found

    def same_reference(a, b, pairs):
        if a[0] != b[0]:
            return False
        if a[0] == 'inside':
            return a[2] == b[2] and b[1] in pairs.get(a[1], ())
        if a[0] == 'fdeless':
            size = sized_symbols(a[1]).get(a[2]) or sized_symbols(b[1]).get(b[2])
            return bool(size) and a[1].bytes_at(a[2], size) == b[1].bytes_at(b[2], size)
        if a[0] == 'object':
            if got == 'compare' and len(a) != len(b):    # one names a .got slot, the other the object
                return False
            return same_object(a[1], a[2], b[1], b[2], pairs, set())
        return original_same(a, b, pairs)

    def same_object(ours, va, target, vb, pairs, stack):
        """Greatest fixpoint: a pair under comparison further up is assumed to correspond; a failure
        is final because pairs only shrink during one match."""
        failed = ours.__dict__.setdefault('_objects_failed', {}).setdefault(target, set())
        key = (va, vb)
        if key in failed:
            return False
        if key in stack:
            return True
        layout = object_layout(lb, ours, va, target, vb)
        ok = layout is not None
        if ok:
            stack.add(key)
            ok = all(same_slot(ours, sa, target, sb, pairs, stack) for _, sa, sb in layout)
            stack.discard(key)
        if not ok:
            failed.add(key)
        return ok

    def same_slot(ours, sa, target, sb, pairs, stack):
        (_, na, xa), (_, nb, xb) = sa, sb
        if na or nb:
            return na == nb and xa == xb
        x, y = ours.names(xa), target.names(xb)
        if x[0] != y[0]:
            return False
        if x[0] == 'object':
            return same_object(ours, xa, target, xb, pairs, stack)
        if x[0] == 'data' and x[1] == y[1] == '.rodata':
            if constants == 'prefix':
                return ours.bytes_at(xa, 4) == target.bytes_at(xb, 4)
            return same_rodata(lb, ours, xa, target, xb, constants)
        return same_reference(x, y, pairs)

    def same_constant(ours, a, va, target, b, vb):
        if got == 'compare':
            xa, xb = got_target(ours, va), got_target(target, vb)
            if (xa is None) != (xb is None):
                return False
            if xa is not None:
                return ours.section_of(xa) != '.rodata' or same_rodata(lb, ours, xa, target, xb, constants)
        if ours.section_of(va) != '.rodata' or lb.jump_table(ours, a, va):
            return original_constant(ours, a, va, target, b, vb)
        if constants == 'full4' and not original_constant(ours, a, va, target, b, vb):
            return False
        return same_rodata(lb, ours, va, target, vb, constants)

    def match(ours, target):
        ours.__dict__.pop('_objects_failed', None)
        return original_match(ours, target)

    lb.Elf.names = names
    lb.same_reference = same_reference
    lb.match = match
    if constants != 'prefix':
        lb.same_constant = same_constant
    return lb
