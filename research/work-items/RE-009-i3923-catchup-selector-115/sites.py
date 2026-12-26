"""Compare call roles and ordered exception-table destinations for the alternate builds."""
from collections import Counter
import hashlib
import json

# A role identifies a call family, not an exact callee. The left key is
# a compiler symbol fragment, the right side node entry VAs or GOT slots.
ROLES = {
    "3raw17h": (0x2BB37C0,),
    "vec..spec_from_iter": (0x235C070, 0x237BED0),
    "10dying_next": (0x2444FA0,),
    "binary_search_by": (0x24C7660,),
    "collect..FromIterator": (0x23B34D0, 0x23A9160),
    "insert_mut": (0x24BC480, 0x24BCD50),
    "_rjem_sdallocx": (0x64DF4A0,),
    "12insert_entry": (0x26D9CB0, 0x26DE2A0),
    "9next_back": (0x239A3D0,),
    "6engine4step": (0x2666C80, 0x2666CD0),
    "split_off": (0x2DD1B80, 0x2DD0B50),
    "panicking5panic": (0x64DF730,),
    "13expect_failed": (0x64DF770,),
    "Drop$GT$4drop17h": (0x24738F0,),
    "4save17h": (0x22ED1F0,),
    "link_digest": (0x452AAB0,),
    "now": (0x64E0990,),
    "hour": (0x64E0F58,),
    "format_inner": (0x64DF6E8,),
    "local": (0x64E0AB8,),
    "plus_days": (0x64E0AA0,),
    "cleanup": (0x64E1220,),
    "5visor17h": (0x2C7D760,),
    "Once4call": (0x64DF9F0,),
    "drop_slow17h5d09": (0x64E6EC8,),
    "spawn_unchecked": (0x2D46820,),
    "pthread_detach": (0x64DFE50,),
    "thread5Inner": (0x64DFE58,),
    "drop_slow17h58ab": (0x64DFE60,),
    "unwrap_failed": (0x64DF6A0,),
    "end_root..Payload": (0x2E02160,),
    "_Unwind_Resume": (0x63F0A50,),
    "io..error..Error": (0x2DF7230,),
    "panic_in_cleanup": (0x64DF4C0,),
}


def classify(code, rows, fields=None):
    """Index calls by family and occurrence in increasing instruction address."""
    base = code[0].address
    pads = sorted({r[2] for r in rows if r[2]})
    refs = {off: (kind, add, name) for off, kind, add, name in fields or []}
    count = Counter()
    result = {}
    for i in code:
        if i.mnemonic != "call":
            continue
        direct = i.size == 5 and i.bytes[0] == 0xe8
        if not direct and not (i.size == 6 and i.bytes[:2] == b"\xff\x15"):
            raise ValueError("unexpected call encoding")
        end = i.address + i.size
        if fields is None:
            dest = end + int.from_bytes(i.bytes[-4:], "little", signed=True)
            role, = [k for k, addresses in ROLES.items() if dest in addresses]
        else:
            kind, add, sym = refs[end - base - 4]
            if add != -4 or kind != (4 if direct else 9) or any(i.bytes[-4:]):
                raise ValueError("call relocation")
            role, = [k for k in ROLES if (k == sym if k in ("now", "hour", "local", "cleanup") else k in sym)]
        count[role] += 1
        covered = [(pads.index(pad) + 1 if pad else 0, action) for start, n, pad, action in rows
                   if start <= end - base - 1 < start + n]
        if len(covered) > 1:
            raise ValueError("ambiguous call coverage")
        result[role, count[role]] = (i.address - base, covered[0] if covered else None)
    return result


def compare(native, model):
    if native.keys() != model.keys() or len(native) != 170:
        raise ValueError("call families")
    pairs = [(role, index, native[role, index], model[role, index]) for role, index in sorted(native)]
    changes = [[r, i, a, b] for r, i, a, b in pairs if a[1] != b[1]]
    digest = hashlib.sha256(json.dumps(pairs, separators=(",", ":")).encode()).hexdigest()
    return dict(calls=len(pairs), matching=len(pairs) - len(changes), differences=changes, pairs_sha256=digest)
