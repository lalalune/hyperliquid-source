"""Recover code references and unwind placement without the store bytes.

Inputs are disjoint code, two adjacent exception records, the dynamic
personality slot and the compiler's own section bytes. No relocation
fields or field values from the captured store are inputs.
"""
from collections import Counter
from bisect import bisect_left
import struct
import capstone
from unwind_compare_115 import require, blank_personality, parse_lsda

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
SIBLINGS = (0x57C49F0, 0x57C5120)
FORWARDER = 0x5B57860
# Call instruction offsets in the two disjoint index writes.
ROLES = {
    "clock": (0x1C, 0x1C), "create": (0x21, 0x21),
    "alloc": (0x1B8, 0x19D), "oom": (0x1E9, 0x1CE),
    "free": (0x2AF, 0x29E), "utc": (0x33C, 0x315),
    "io": (0x426, 0x5B6), "put": (0x444, 0x465),
    "destroy": (0x4EA, 0x509), "write": (0x5D2, 0x61D),
    "unwind": (0x707, 0x786),
}
# Candidate length and distinctive outgoing direct edges with counts.
# The sole key call at +0xcf in the scan identifies the row key builder.
PATTERNS = {
    "entry": (1625, {0x57C4620: 1}),
    "writer": (477, {0x4E507B0: 1, 0x50E4C70: 1}),
    "encode": (533, {0x57CF860: 5, 0x5AF7A60: 1}),
    "release": (620, {0x57DB6F0: 2, 0x5B4DF60: 1, 0x5254400: 1}),
}


def instructions(start, text):
    return {i.address - start: i for i in MD.disasm(text, start)}


def call(code, offset):
    i = code.get(offset)
    require(i is not None and i.mnemonic == "call", f"witness call at +{offset:#x}")
    if i.bytes[0] == 0xE8 and i.size == 5:
        return (4, i.operands[0].imm)
    require(i.bytes[:2] == b"\xff\x15" and i.size == 6, "witness call encoding")
    return (9, i.address + i.size + i.disp)


def bind(pool):
    """No image access. The complete store, its caller-specific metadata and
    its own code references are absent from this dictionary."""
    edges, evidence = {}, {}
    callers = [instructions(a, pool[a]) for a in SIBLINGS]
    for label, offsets in ROLES.items():
        a, b = (call(c, off) for c, off in zip(callers, offsets))
        require(a == b, f"row writer disagreement for {label}")
        edges[label] = a
        evidence[label] = {"sites": [hex(start + off) for start, off in zip(SIBLINGS, offsets)]}
    outer = instructions(FORWARDER, pool[FORWARDER])
    for off, label in [(0x2B, "utc"), (0x18B, "unwind")]:
        require(call(outer, off) == edges[label], "archive caller disagreement")
    edges["panic"] = call(outer, 0x190)
    evidence["panic"] = {"sites": [hex(FORWARDER + 0x190)]}
    for name, (size, expected) in PATTERNS.items():
        candidates = [a for a, buf in pool.items() if len(buf) == size]
        hits = []
        for addr in candidates:
            code = instructions(addr, pool[addr])
            refs = [i for i in code.values() if i.mnemonic == "call" and i.bytes[0] == 0xE8]
            counts = Counter(i.operands[0].imm for i in refs)
            if all(counts[target] == n for target, n in expected.items()):
                hits.append((addr, refs))
        require(len(hits) == 1, f"nonunique child for {name}")
        addr, refs = hits[0]
        edges[name] = (4, addr)
        evidence[name] = {"size": size, "candidates": len(candidates),
                          "hits": [hex(addr)],
                          "children": [[hex(i.address), hex(i.operands[0].imm)]
                                       for i in refs if i.operands[0].imm in expected]}
    entry = edges["entry"][1]
    scan = instructions(entry, pool[entry])
    require(call(scan, 0x57) == edges["clock"] and call(scan, 0x317) == edges["clock"],
            "tracker clock calls")
    edges["key"] = call(scan, 0xCF)
    evidence["key"] = {"sites": [hex(entry + 0xCF)]}
    require(len(set(edges.values())) == len(edges) == 17, "ambiguous call assignment")
    return call(outer, 0x14F), edges, evidence


def collect(image, start, end):
    """Only export FDEs that do not intersect the body under test."""
    sizes = {size for size, _ in PATTERNS.values()}
    return {a: image.body(a, r["end"] - a) for a, r in image.fdes.items()
            if (r["end"] <= start or a >= end) and
            (a in (*SIBLINGS, FORWARDER) or r["end"] - a in sizes)}


def align4(n):
    return (n + 3) & ~3


def adjacent(image, start, write):
    """The preceding Rust FDE is the DB write. Its own CIE reference,
    end and LSDA fix the expected start of the missing records."""
    visible = {a: row for a, row in image.fdes.items() if a != start}
    before = visible[write]
    fde = before["fde"]
    record = image._record_bytes(fde)
    cie = fde + 4 - struct.unpack_from("<I", record, 4)[0]
    require(before["cie"] == cie and record[16] == 4, "adjacent Rust frame")
    lsda = fde + 17 + struct.unpack_from("<i", record, 17)[0]
    require(lsda == before["lsda"], "adjacent table address")
    pos = image._offset(".gcc_except_table", lsda)
    require(image.data[pos:pos + 2] == b"\xff\xff", "adjacent cleanup table")
    prior_table = parse_lsda(image.data, pos, pos + 256, None)
    next_record = min((r for r in visible.values() if r["fde"] > fde),
                      key=lambda r: r["fde"])
    require(next_record["cie"] == cie, "adjacent shared CIE")
    personality = [slot for slot, symbol in image.slots.items() if symbol == "rust_eh_personality"]
    require(len(personality) == 1, "Rust personality binding")
    hdr = image.secs[".eh_frame_hdr"]
    loc = hdr["offset"]
    require(image.data[loc:loc + 4] == b"\x01\x1b\x03\x3b", "header table format")
    pos = bisect_left(sorted(visible), start)
    require(0 < pos < len(visible), "unwind header position")
    return dict(cie=cie, fde=fde + len(record), lsda=align4(lsda + len(prior_table["raw"])),
                personality=personality[0], header=hdr["address"], index=pos,
                next_fde=next_record["fde"], next_lsda=next_record["lsda"])


def render(where, start, obj):
    """Link unedited object record contents at the predicted placements."""
    cfa, blob = bytearray(obj["cfa"]), bytearray(obj["cie"])
    cie, fde, lsda = (where[x] for x in ("cie", "fde", "lsda"))
    _, offset = blank_personality(blob, "zPLR")
    require(blob[offset:offset + 4] == bytes(4) and obj["personality"] == "rust_eh_personality",
            "compiler personality relocation")
    struct.pack_into("<i", blob, offset, where["personality"] - cie - offset)
    require(cfa[:5] == b"\x04" + bytes(4) and obj["types"] == (), "compiler LSDA relocation")
    struct.pack_into("<i", cfa, 1, lsda - fde - 17)
    data = struct.pack("<IIiI", len(cfa) + 12, fde + 4 - cie, start - fde - 8, obj["range"]) + cfa
    require(fde + len(data) == where["next_fde"], "FDE spacing")
    require(align4(lsda + len(obj["lsda"])) == where["next_lsda"], "LSDA spacing")
    header = where["header"]
    hdr = struct.pack("<ii", start - header, fde - header)
    return {".eh_frame_hdr": (header + 12 + 8 * where["index"], hdr),
            "cie": (cie, bytes(blob)), "fde": (fde, data),
            ".gcc_except_table": (lsda, bytes(obj["lsda"]))}


def validate_records(image, pieces):
    result = {}
    for name, (address, blob) in pieces.items():
        section = ".eh_frame" if name in ("cie", "fde") else name
        p = image._offset(section, address)
        require(blob == image.data[p:p + len(blob)], f"linked {name} comparison")
        result[name] = {"address": hex(address), "bytes": len(blob), "hex": blob.hex()}
    return result


def validate_body(body, native):
    require(len(native) == len(body) == 1355 and body == native, "placed text")
