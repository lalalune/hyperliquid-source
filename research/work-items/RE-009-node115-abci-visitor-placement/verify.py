"""Static #115 visitor comparison. Placement only consumes .rodata and FDE starts."""
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import abci_state_read115 as elf
from byte_progress import compare, digest, require

# The previous census identifies the diagnostic at each address. These are
# function VAs, not string VAs. No displacement or linked digest enters predict.
GROUPS = {
    "tuple struct AbciDigest": [0x292D2B0, 0x41C6970, 0x53D5AB0],
    "struct AbciStateDe": [0x22F5C60, 0x3C4D7B0, 0x5616DD0],
    "unit struct ColdHardQuorumPolicy": [0x2420960, 0x42297B0, 0x53D63D0],
    "struct ColdQuorumL1Hash": [0x57D1970],
    "struct HardforkHashTracker": [0x27737D0, 0x4229100, 0x5B094D0],
    "struct HashHardQuorum": [0x27731B0, 0x4229120, 0x5B09050],
    "struct HashSignatureTracker": [0x2773B90, 0x4228F10, 0x5B09030],
    "tuple struct L1TxHash": [0x2773070, 0x4229160, 0x4D9C630],
    "struct LtHash": [0x36CD190],
    "struct LtHashes": [0x38DBB80],
    "unit struct NoopHardQuorumPolicy": [0x2773C90, 0x4229140, 0x5942450],
    "enum QuorumStatus": [0x292C9D0, 0x36CD050, 0x53D5D70],
    "struct VoteAbciDigestAction": [0x29B03B0, 0x4459FD0, 0x5941E70],
    "struct VoteL1HashAction": [0x292DD70, 0x4454BA0, 0x5942830],
}


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def candidates(pool, va, text):
    hits = []
    for match in re.finditer(re.escape(text.encode()), pool):
        tail = pool[match.end():match.end() + 32]
        if re.match(rb" with [0-9]+ elements?", tail):
            continue
        if any(other.startswith(text) and other != text and
               pool.startswith(other.encode(), match.start()) for other in GROUPS):
            continue
        hits.append(va + match.start())
    return hits


def predict(pool, va, units, source):
    require(set(units) == set(GROUPS) and len(source) == 25 * len(units), "unit inventory")
    placements = {}
    for i, (text, starts) in enumerate(GROUPS.items()):
        unit = units[text]
        body = source[i*25:(i+1)*25]
        require(unit["offset"] == i*25 and unit["sha256"] == digest(body), "source hash")
        field, = unit["relocations"]
        require(field == dict(offset=14, width=4, kind=2, addend=-4)
                and body[14:18] == bytes(4), "unexpected relocation")
        hits = candidates(pool, va, text)
        require(len(hits) in (1, len(starts)), f"ambiguous pool for {text}")
        for rank, start in enumerate(sorted(starts)):
            dest = hits[0] if len(hits) == 1 else hits[rank]
            linked = bytearray(body)
            struct.pack_into("<i", linked, field["offset"],
                             dest + field["addend"] - start - field["offset"])
            require(start not in placements, "duplicate start")
            placements[start] = (text, hits, dest, body, bytes(linked))
    return placements


def reproduce(units, source):
    data = elf.TARGET.read_bytes()
    elf.authenticate(data)
    sections, index = elf.unwind_index(data)
    ro = elf.one_section(sections, ".rodata")
    pool = elf.read_va(data, sections, ro["address"], ro["size"])
    predictions = predict(pool, ro["address"], units, source)
    _, fdes = elf.eh_frame_records(data, sections)
    indexed = {(r["start"], r["fde"]) for r in index}
    selected = {r["start"]: r for r in fdes if r["start"] in predictions}
    require(len(selected) == len(predictions) == 36, "missing FDE")
    linked = bytearray()
    records = []
    for start, (text, hits, dest, body, placed) in sorted(predictions.items()):
        fde = selected[start]
        require((start, fde["fde"]) in indexed and fde["end"] == start + len(body), "FDE drift")
        target = elf.read_va(data, sections, start, len(body), True)
        before = compare(body, target, units[text]["relocations"])
        require(before["relocation_qualified"] and placed == target, hex(start))
        records.append(dict(start=start, fde=fde["fde"], text=text, candidates=hits,
                            destination=dest, offset=len(linked), linked_sha256=digest(placed),
                            unplaced_differences=before["raw_difference_offsets"]))
        linked.extend(placed)
    return dict(target_sha256=elf.TARGET_SHA256, units=units, records=records,
                raw_before=len(linked)-sum(len(r["unplaced_differences"]) for r in records),
                raw_after=len(linked), masks_after=[]), linked


def verify():
    expected = json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_220_0034)
    results, linked = reproduce(expected["units"], (HERE / "source.bin").read_bytes())
    require(results == expected and linked == (HERE / "linked.bin").read_bytes(), "packet drift")
    print(HERE.name, elf.TARGET_SHA256)
    print(len(results["records"]), "complete FDEs,", results["raw_before"],
          "raw before,", results["raw_after"], "raw after, no masks")


if __name__ == "__main__":
    verify()
