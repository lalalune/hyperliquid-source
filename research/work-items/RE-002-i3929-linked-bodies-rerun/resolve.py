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

Every other kind keeps the original rule. The imported module is patched in place; linked_bodies.py and
its records.json stay unchanged. Like the original rules, these only keep or remove pairs.
"""
import bisect
import struct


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


def install(lb):
    original_names, original_same = lb.Elf.names, lb.same_reference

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

    lb.Elf.names = names
    lb.same_reference = same_reference
    return lb
