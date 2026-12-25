"""Predict #115 compiler unwind records using neighboring FDEs, before reading each subject."""
from bisect import bisect_left
import struct

from bindings import DIAG, FORWARD, GROUP, LOOKUP, POLL, ROUTES, WINDOWS, prior, read, require, sha, word

# The previously registered join failure is also a control. The poll's LSDA
# already belongs to #3922. A layout packet covers route frames and
# the substantive part of each corresponding exception table.
POSITIONS = sorted(prior.FDE.values())
SUBJECTS = {prior.FDE[a] for a in WINDOWS}


def adjacent(pos):
    require(pos not in SUBJECTS, "neighbor must be independent")
    buf = read(pos, 21)
    cie = pos+4-word(buf, 4)
    lsda = pos+17+word(buf, 17) if buf[16] else 0
    return cie, lsda


def plan(inputs):
    """Populate P-relative fields from the FDE search index and sibling records."""
    result = {}
    for a in WINDOWS:
        raw, _, obj = inputs[a]
        fde = bytearray.fromhex(obj["fde"])
        ls = bytes.fromhex(obj["lsda"])
        require(word(fde, 12) == len(raw) and word(fde, 8) == 0, "compiler extent")
        pos = prior.FDE[a]
        i = bisect_left(POSITIONS, pos)
        following = POSITIONS[i+1]
        lo = i-1
        hi = i+1
        while POSITIONS[lo] in SUBJECTS:
            lo -= 1
        while POSITIONS[hi] in SUBJECTS:
            hi += 1
        cie, before = adjacent(POSITIONS[lo])
        second, after = adjacent(POSITIONS[hi])
        require(cie == second, "inconsistent neighbor CIEs")
        require(cie == (0x103d604 if ls else 0xca6ed8), "unexpected CIE")
        require(following-pos == len(fde), "predicted extent")
        at = 0
        if ls:
            require(word(fde, 17) == 0 and before < after, "compiler exception relocation")
            # Usually tightly packed at the next table. Two adjacent subject
            # FDEs share a single independently known upper bound.
            at = after-len(ls)
            if a == FORWARD:
                at -= len(bytes.fromhex(inputs[GROUP][2]["lsda"]))
            elif a == POLL:
                # More tables intervene before the next FDE's LSDA. The preceding
                # typed table has a negative filter. Its type list is empty.
                lead = read(before, 5)
                require(lead[:2] == b"\xff\x9b" and lead[2] < 128 and lead[3] == 1,
                        "previous typed LSDA")
                types = before+3+lead[2]
                require(read(before+5+lead[4], 2) == b"\x7f\0" and read(types, 1) == b"\0",
                        "previous negative filter and terminator")
                at = (types+1+3) & ~3
            require(before < at <= after-len(ls), "exception table bounds")
            struct.pack_into("<i", fde, 17, at-pos-17)
        else:
            require(a == LOOKUP and not before and not after, "no exception table")
        struct.pack_into("<ii", fde, 4, pos+4-cie, a-pos-8)
        result[a] = pos, bytes(fde), at, ls
    return result


def compare(plans, inputs):
    entries, blob = [], bytearray()
    for a, (pos, fde, at, lsda) in plans.items():
        obj = inputs[a][2]
        for section, address, rebuilt, source in [
            (".eh_frame", pos, fde, bytes.fromhex(obj["fde"])),
            (".gcc_except_table", at, lsda, bytes.fromhex(obj["lsda"])),
        ]:
            if not address:
                continue
            staged = not (a == DIAG or (a == POLL and section == ".gcc_except_table")
                          or a in ROUTES)
            target = read(address, len(rebuilt))
            require(target == rebuilt and target != read(address+1, len(rebuilt)),
                    f"placement {a:#x} {section}")
            if staged:
                entries.append(dict(section=section, owner=a, address=address, size=len(rebuilt),
                                    source_offset=len(blob), raw_sha256=sha(source),
                                    placed_sha256=sha(rebuilt),
                                    raw_equal=sum(x == y for x, y in zip(source, target))))
                blob.extend(rebuilt)
    print("additional unwind records", len(entries), "bytes", len(blob),
          "before placement", sum(e["raw_equal"] for e in entries))
    return entries, blob

