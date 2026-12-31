# SPDX-License-Identifier: MIT
"""Compare the broadcast constructor's unwind independently of its unequal code."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
PROBE = HERE.parent / "RE-008-i3926-link-fanout"
sys.path[:0] = [str(HERE.parents[2] / "tools"), str(PROBE)]
import measure
import unwind_compare_115 as u
import unwind_registry as registry

ADDRESS = 0x57E7B00
SYMBOL = r"_RNvNtCs[0-9A-Za-z]+_3net5table9broadcast"
# Object field -> (ELF relocation type, symbol fragment, target PLT destination or GOT slot).
DROP = (9, "9drop_slow", 0x64E4CB8)
PANIC = (9, "16panic_in_cleanup", 0x64DF4C0)
CALLS = {
    0x022: (4, "8Timespec3now", 0x5C842E0),
    0x196: (4, "8Iterator4next", 0x5133B60),
    0x228: (9, "memcmp", 0x64DFB50),
    0x2D3: (4, "5TimedE4push", 0x581AAB0),
    0x39A: DROP, 0x3BA: DROP, 0x3E2: DROP, 0x3EA: PANIC, 0x408: DROP,
    0x410: (4, "_Unwind_Resume", 0x63F0A50), 0x416: PANIC,
}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def extract(objects):
    hits = []
    for obj in objects:
        for names, sh, start, length in obj.functions():
            for symbol in names:
                if re.fullmatch(SYMBOL, symbol):
                    hits.append((obj, sh, start, length, symbol))
    (obj, sh, start, length, symbol), = hits
    body, spans = obj.body(sh, start, length)
    require(start == 0 and length == 1050, "broadcast extent")
    require(spans == tuple((k, 4) for k in CALLS), "field spans")
    for k, (kind, fragment, _) in CALLS.items():
        found, index, addend = obj.relocations(sh)[k]
        require((found, addend) == (kind, -4) and fragment in obj.symbol(index), "compiler operand")
    # Match the initial-location relocation to this exact compiler symbol.
    frame = obj.frame(sh, start)
    section, pos, end, (cie, info), cie_at = obj._sites[sh, start]
    rel = obj.relocations(section)
    kind, index, addend = rel[pos + 8]
    require((kind, obj.symbol(index), addend) == (2, symbol, start), "FDE symbol")
    _, field = u.blank_personality(cie, info["augmentation"])
    kind, index, addend = rel[cie_at + field]
    personality = obj.symbol(index)
    require((kind, personality, addend) == (2, "DW.ref.rust_eh_personality", 0), "personality")
    table, at = obj.place(rel[pos + 17])
    require(at == 0 and not obj.relocations(table), "unexpected LSDA relocations")
    raw = obj.section(table)
    require(raw[:len(frame["lsda"])] == frame["lsda"] and not any(raw[len(frame["lsda"]):]), "LSDA size")
    doc = dict(body_sha256=hashlib.sha256(body).hexdigest(), cie_distance=pos + 4 - cie_at,
               fde=obj.section(section)[pos:end].hex(), cie=cie.hex(),
               cie_relocations=[[field, kind, personality, addend]],
               lsda=frame["lsda"].hex(), lsda_relocations=[])
    require(u.cause(registry.compiled_frame(doc), frame) == "equal", "stored unwind")
    return body, doc


def check(target, body, doc):
    fde = bytes.fromhex(doc["fde"])
    require(len(fde) == 84 and struct.unpack_from("<III", fde) == (80, doc["cie_distance"], 0)
            and fde[16:21] == b"\x04" + bytes(4), "unplaced FDE header")
    frame = registry.compiled_frame(doc)
    want = target.frame(ADDRESS)
    require(len(body) == frame["range"] == want["range"] == 1050, "extent")
    require(u.cause(frame, want) == "equal", "unwind")
    require(registry.frame_sizes(frame) == (84, 49) and len(frame["sites"]) == 7, "frame sizes")
    captured = target.body(ADDRESS, len(body))
    masked = set()
    for k, (kind, _, dest) in CALLS.items():
        op = b"\xe8" if kind == 4 else b"\xff\x15"
        require(body[k - len(op):k] == captured[k - len(op):k] == op, "call opcode")
        require(body[k:k + 4] == bytes(4), "unplaced field")
        require(ADDRESS + k + 4 + struct.unpack_from("<i", captured, k)[0] == dest, "call destination")
        masked.update(range(k, k + 4))
    raw = [i for i, (a, b) in enumerate(zip(body, captured)) if a != b]
    fixed = [i for i in raw if i not in masked]
    require(hashlib.sha256(body).hexdigest() == doc["body_sha256"], "body digest")
    require(len(raw) == 222 and len(fixed) == 188 and (fixed[0], fixed[-1]) == (22, 295), "code differs")
    return frame, fixed


def ledger(frame):
    size, lsda = registry.frame_sizes(frame)
    return ("start\tpacket\tresult\trecord\tfde_bytes\tlsda_bytes\tsymbol\n"
            f"{ADDRESS:x}\t{PROBE.name}\tequal\t{registry.frame_digest(frame)}\t{size}\t{lsda}\tnet::table::broadcast\n")


def controls(target, body, doc):
    for key, first in [("fde", 21), ("lsda", 0)]:
        data = bytes.fromhex(doc[key])
        for i in range(first, len(data)):
            change = bytearray(data)
            change[i] ^= 1
            try:
                check(target, body, dict(doc, **{key: change.hex()}))
            except (ValueError, IndexError, struct.error):
                continue
            raise ValueError(f"{key} byte {i} escaped")
        print(key, len(data) - first, "corruptions rejected")
    for k in CALLS:
        change = bytearray(body)
        change[k] = 1
        try:
            check(target, change, doc)
        except ValueError as error:
            require(str(error) == "unplaced field", "unexpected control")
        else:
            raise ValueError(f"field {k} escaped")
    print("all 11 relocation writes rejected")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--rebuild", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    binary, records, results = HERE / "constructor.bin", HERE / "frame.json", HERE / "results.tsv"
    if args.rebuild or args.write:
        folder = measure.build(constructor=True)
        body, doc = extract(u.Object(f.read_bytes()) for f in folder.glob("app-*.net.*.rcgu.o"))
    else:
        body, doc = binary.read_bytes(), json.loads(records.read_text())
    target = u.load_target()
    frame, fixed = check(target, body, doc)
    print("unplaced", len(body), hashlib.sha256(body).hexdigest())
    print("target", hashlib.sha256(target.body(ADDRESS, len(body))).hexdigest())
    print("unwind", registry.frame_digest(frame), "sites", frame["sites"])
    print("fixed differences", len(fixed), "offsets", " ".join(hex(k) for k in fixed))
    controls(target, body, doc)
    if args.write:
        binary.write_bytes(body)
        records.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
        results.write_text(ledger(frame))
    require(binary.read_bytes() == body and json.loads(records.read_text()) == doc, "fresh build differs")
    require(results.read_text() == ledger(frame), "ledger")


if __name__ == "__main__":
    main()
