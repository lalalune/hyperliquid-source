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
RIP-relative operand of any FDE body or a RELATIVE relocation), at least 4 and at most CAP bytes. That
rule is never looser than the original one. constants='prefix' keeps the original 4-byte rule.

The imported module is patched in place; linked_bodies.py and its records.json stay unchanged. Like the
original rules, these only keep or remove pairs.
"""
import bisect
import struct

CAP = 4096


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


def rodata_bounds(lb, elf):
    """Sorted .rodata addresses that elf references, plus the end of .rodata."""
    bounds = elf.__dict__.get('_rodata_bounds')
    if bounds is None:
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        found = {value for kind, value in elf.slot.values() if kind == 'address' and elf.section_of(value) == '.rodata'}
        for start in elf.fdes:
            body = elf.body(start)
            try:
                fields = lb.operands(md, body, start)
            except ValueError:
                continue
            for at, end in fields:
                va = start + end + struct.unpack_from('<i', body, at)[0]
                if elf.section_of(va) == '.rodata':
                    found.add(va)
        addr, _, size = elf.sections['.rodata']
        bounds = elf._rodata_bounds = sorted(found | {addr + size})
    return bounds


def constant_extent(lb, elf, va):
    bounds = rodata_bounds(lb, elf)
    i = bisect.bisect_right(bounds, va)
    return max(4, min(bounds[i] - va, CAP))


def install(lb, constants='full'):
    original_names, original_same, original_constant = lb.Elf.names, lb.same_reference, lb.same_constant

    def names(self, va):
        found = original_names(self, va)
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
        return original_same(a, b, pairs)

    def same_constant(ours, a, va, target, b, vb):
        if not original_constant(ours, a, va, target, b, vb):
            return False
        if ours.section_of(va) != '.rodata' or lb.jump_table(ours, a, va):
            return True
        size = constant_extent(lb, ours, va)
        return ours.bytes_at(va, size) == target.bytes_at(vb, size)

    lb.Elf.names = names
    lb.same_reference = same_reference
    if constants == 'full':
        lb.same_constant = same_constant
    elif constants != 'prefix':
        raise ValueError(constants)
    return lb
