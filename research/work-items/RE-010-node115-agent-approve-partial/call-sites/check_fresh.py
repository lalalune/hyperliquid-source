"""Negative controls for independently resolved approval call fields."""
import struct
import sys

from approval_links import check_fields, resolve
from byte_progress import require


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("accepted broken approval link")


def controls(original, body, va, calls, refs, syms, read, secs, rela):
    print(f"linked {va:#x}, probe offset, node destination, old -> fresh, probe destination", file=sys.stderr)
    for pos, (width, address) in refs.items():
        end = pos + width + 4
        print(f"{pos:#x} {calls[pos][1]:#x} {original[pos:end].hex()} -> "
              f"{body[pos:end].hex()} {address:#x}", file=sys.stderr)
    reject(check_fields, original, body[:-1], va, refs)
    for at in range(len(body)):
        bad = bytearray(body)
        bad[at] ^= 1
        reject(check_fields, original, bad, va, refs)

    # A real second instantiation has the same name (apart from its hash)
    # and width. Redirecting the call there preserves all coarse classes.
    pos, = [p for p, (_, d, _, _, _) in calls.items() if d in (0x4716d90, 0x3ee6c20)]
    _, dest, stem, size, prefix = calls[pos]
    width, addr = refs[pos]
    other, = [a for a, (s, n) in syms.items() if n == size and s.startswith(stem) and a != addr]
    require(read(other, len(prefix)) != prefix, "indistinguishable helper")
    redirect = bytearray(body)
    struct.pack_into("<i", redirect, pos + width, other - va - pos - width - 4)
    reject(check_fields, original, redirect, va, refs)
    altered = dict(syms)
    altered[addr] = (syms[addr][0] + "extra", size)
    reject(resolve, calls, altered, read, secs, rela)
    del altered[addr]
    reject(resolve, calls, altered, read, secs, rela)
    reject(resolve, calls, syms, lambda a, n: read(addr if a == other else a, n), secs, rela)
    reject(resolve, calls, syms, lambda a, n: read(other if a == addr else a, n), secs, rela)

    slots = [slot for width, slot in refs.values() if width == 2]
    for slot in slots:
        off, = [24 * i for i, (s, _, _) in enumerate(struct.iter_unpack("<QQq", rela)) if slot == s]
        bad = bytearray(rela)
        bad[off + 16] ^= 1
        reject(resolve, calls, syms, read, secs, bad)
        reject(resolve, calls, syms, read, secs, rela + rela[off:off+24])
    print(f"rejected {len(body)} byte mutations, truncation, same-width redirect, renamed, missing, "
          f"ambiguous and wrong helper at {dest:#x}, {len(slots)} changed and duplicated slots",
          file=sys.stderr)
