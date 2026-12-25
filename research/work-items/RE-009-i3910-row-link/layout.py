"""Place compiler FDEs and LSDAs using the #115 search index and disjoint neighbors."""
from bisect import bisect_left
from pathlib import Path
import json
import struct
import sys

from extract import HERE, require, word

WORK = Path("research/work-items")
sys.path.insert(0, str(WORK/"RE-009-i3910-archive-cleanup"))
import census as prior
from check import SHA, addresses
from visitor import data, read, secs

PROJECTION, READER, PAIR, ROW, WRITER, VECTOR = (
    0x231bc30, 0x18a49a0, 0x26b51d0, 0x2781840, 0x57e3180, 0x5b4df60)
ROLES = {PROJECTION: "projection", READER: "row", PAIR: "pair",
         ROW: "row", WRITER: "writer", VECTOR: "vector"}
FDE = prior.FDE
POSITIONS = sorted(FDE.values())
DYNAMIC, RESUME = addresses(data, secs)
TEXT, SIZE = (secs[".text"][k] for k in ("address", "size"))


def independent(addr):
    """Extract the CIE and exception table addresses of an adjacent indexed function."""
    require(addr not in [FDE[a] for a in ROLES], "neighbor is a subject")
    entry = read(addr, 21)
    require(entry[16] == 4, "typed neighbor")
    return addr+4-word(entry, 4), addr+17+word(entry, 17)


def next_exception(addr):
    """Follow the type-table offset and negative filter, then align to four bytes."""
    lead = read(addr, 5)
    require(lead[:2] == b"\xff\x9b" and lead[2] < 128 and lead[3] == 1 and lead[4] < 128,
            "neighbor type table")
    types = addr+3+lead[2]
    actions = addr+5+lead[4]
    require(actions+2 <= types and read(actions, 2) == b"\x7f\0"
            and not any(read(actions+2, types-actions-1)), "negative filter")
    return (types+4) & ~3


def exceptions(inputs):
    tables = {}
    for a, key in ROLES.items():
        obj = inputs[key]
        body, fde, lsda = [bytes.fromhex(obj[k]) for k in ("body", "fde", "lsda")]
        p = FDE[a]
        i = bisect_left(POSITIONS, p)
        lo, hi = POSITIONS[i-1], POSITIONS[i+1]
        cie, lower = independent(lo)
        second, upper = independent(hi)
        require(second == cie == 0x103d604 and lo+4+word(read(lo, 4), 0) == p, "adjacent CIE")
        require(hi-p == len(fde) == word(fde, 0)+4 and word(fde, 12) == len(body)
                and not word(fde, 8) and fde[16] == 4 and not word(fde, 17), "object frame")
        addr = upper-len(lsda)
        require(lower < addr < upper and addr % 4 == 0, "neighbor LSDA bounds")
        # Five intervals contain only the preceding table before this LSDA.
        # Two additional typed tables intervene in the vector interval.
        preceding = [lower]
        if a == VECTOR:
            preceding.append(next_exception(preceding[-1]))
            preceding.append(next_exception(preceding[-1]))
        require(next_exception(preceding[-1]) == addr, "LSDA placement from both ends")
        placed = bytearray(fde)
        struct.pack_into("<ii", placed, 4, p+4-cie, a-p-8)
        struct.pack_into("<i", placed, 17, addr-p-17)
        tables[a] = dict(fde=(p, bytes(placed)), lsda=(addr, lsda),
                         cie=cie, preceding=preceding, bounds=[lo, hi, lower, upper])
    return tables


def withheld(inputs, tables, fill):
    regions = []
    for a, key in ROLES.items():
        regions.append((a, a+len(inputs[key]["body"])//2))
        for name in ("fde", "lsda"):
            p, b = tables[a][name]
            regions.append((p, p+len(b)))
    regions.sort()
    require(all(x[1] <= y[0] for x, y in zip(regions, regions[1:])), "subject overlap")
    # Reads on text use a copy made by concatenating only outside fragments.
    # Every other read must be disjoint from the protected ranges.
    text = bytearray([fill])*SIZE
    cursor = TEXT
    for a, end in regions:
        if TEXT <= a < TEXT+SIZE:
            text[cursor-TEXT:a-TEXT] = read(cursor, a-cursor)
            cursor = end
    text[cursor-TEXT:] = read(cursor, TEXT+SIZE-cursor)
    require(len(text) == SIZE, "text length")

    underlying = read

    def guard(a, n):
        if TEXT <= a and a+n <= TEXT+SIZE:
            return bytes(text[a-TEXT:a-TEXT+n])
        require(not any(a < end and a+n > lo for lo, end in regions), "subject data access")
        return underlying(a, n)
    return guard, text, regions


def input_sections():
    return json.loads((HERE/"objects.json").read_bytes())
