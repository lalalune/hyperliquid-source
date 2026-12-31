"""RE-009. Bind direct calls from the three #115 checkpoint scanners."""
import argparse
import json
import sys
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent / "RE-009-node115-checkpoint-scan-errors"
sys.path.insert(0, str(PARENT))
from verify_scan import SHA256, at, compare, load_image, require, sha, signed, verify_target

# Read across columns for the analogous direct callee in each scanner.
SCANS = (0x25d3f20, 0x59ffa30, 0x4468e30)
TARGETS = {
    "clone": (0x245ff70, 0x5223620, 0x391def0),
    "message": (0x2a02000, 0x4ece230, 0x43030c0),
    "split": (0x25fa9c0, 0x5a5d060, 0x44e56d0),
    "marker": (0x1696b90,) * 3,
    "tree release": (0x24495b0, 0x51ded00, 0x3909c40),
    "accepted vector cleanup": (0x25f8fd0, 0x5a3ce60, 0x44ddae0),
    "path vector cleanup": (0x25fa380, 0x5a51480, 0x44e2d50),
    "directory set cleanup": (0x2472d50, 0x524ebc0, 0x392f780),
    "resume": (0x63f0a50,) * 3,
}


def direct_calls(image):
    dec = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    scans = []
    for col, start in enumerate(SCANS):
        end = image.exact_fde(start)[1]
        raw = at(image, start, end-start)
        decoded = list(dec.disasm(raw, start))
        require(sum(ins.size for ins in decoded) == len(raw), "truncated scan")
        destinations = {group[col]: name for name, group in TARGETS.items()}
        sites = []
        for ins in decoded:
            if ins.mnemonic == "call" and ins.bytes[0] == 0xe8:
                dest = ins.address + 5 + signed(ins.bytes, 1)
                require(ins.op_str == hex(dest), "direct call")
                if dest != 0x63f0a50:
                    image.exact_fde(dest)
                sites.append(dict(site=ins.address, target=dest, role=destinations[dest]))
        prefix = ["clone", "message"] if col < 2 else ["message", "clone"]
        require([s["role"] for s in sites] == prefix + ["split", "marker"] + ["message"]*2
                + ["tree release"]*4 + list(TARGETS)[5:], "scanner calls")
        scans.append(dict(start=start, end=end, sha256=sha(raw), sites=sites))
    return scans


def bound(row, code, target):
    va = row["start"]
    result = compare(code, target, row["relocations"])
    if not result["relocation_qualified"]:
        return None
    for edge in row["bindings"]:
        pos = edge["offset"]
        if va + pos + 4 + signed(target, pos) != edge["destination"]:
            return None
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    verify_target(image)
    scans = direct_calls(image)
    parent = json.loads((PARENT / "records.json").read_text())
    require(parent["target_sha256"] == SHA256, "prior target")
    source = bytes.fromhex((PARENT / "rebuilt.hex").read_text())
    original = {r["start"]: r for r in parent["records"]}
    rel = image.relative()
    # Distinguish the 80-byte message construction from other anyhow payloads.
    require(image.exact_fde(0x2a020b0)[1] == 0x2a02157, "constructor extent")
    require(at(image, 0x2a020b5, 3) == b"\x48\x8d\x05" and
            0x2a020bc + signed(at(image, 0x2a020b8, 4), 0) == 0x6444bb8, "constructor table")
    table = [rel[0x6444bb8 + 8*i] for i in range(6)]
    require(table == [0x2a01a40, 0x2a017f0, 0x2a01bf0, 0x2a01d30, 0x2a01ee0, 0x2a01bb0],
            "error vtable")
    downcast = original[0x4303060]
    size = downcast["source_size"]
    off = downcast["source_offset"]
    require(bound(dict(downcast, start=table[3]), source[off:off+size], at(image, table[3], size)),
            "message type and payload offset")
    records, raw = [], bytearray()
    for va, origin, operand in [(0x25fa9c0, 0x44e56d0, 0x6431cc0),
                                (0x5a5d060, 0x44e56d0, 0x64b6f98),
                                (0x2a02000, 0x43030c0, 0x2a020b0)]:
        prior = original[origin]
        size, offset = prior["source_size"], prior["source_offset"]
        code = source[offset:offset+size]
        end = image.exact_fde(va)[1]
        require(end-va == size and sha(code) == prior["source_body_sha256"], "rebuild span")
        target = at(image, va, size)
        edges = [dict(e) for e in prior["bindings"]]
        require([e["offset"] for e in edges] == [r["offset"] for r in prior["relocations"]],
                "one destination per relocation")
        if origin == 0x44e56d0:
            loc, = [e for e in edges if "location" in e]
            require(list(image.location(operand, rel)) == loc["location"], "split source location")
            loc["destination"] = operand
            require(target[0x11d] == 0xe8 and signed(target, 0x11e) == -0x122, "recursive split")
        else:
            call, = [e for e in edges if "9construct17" in e["symbol"]]
            call["destination"] = operand
        item = dict(prior, start=va, end=end, target_hex=target.hex(), target_body_sha256=sha(target),
                    source_offset=len(raw), bindings=edges, reference=origin)
        item["comparison"] = bound(item, code, target)
        require(item["comparison"], "body or binding")
        for index in range(size):
            changed = bytearray(target)
            changed[index] ^= 1
            require(not bound(item, code, changed), "undetected corruption")
        print(hex(va), prior["role"], size, "bytes", item["comparison"]["raw_equal_bytes"],
              "raw equal", len(edges), "operands")
        raw.extend(code)
        records.append(item)
    windows = [dict(start=r["start"], end=r["end"]) for r in records]
    result = dict(target_sha256=SHA256, scans=scans, error_table=table, records=records, windows=windows)
    for name, content in [("records.json", json.dumps(result, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", raw.hex()+"\n")]:
        path = HERE / name
        if args.write:
            path.write_text(content)
        require(content == path.read_text(), name)
    print(SHA256, cs.__version__, sum(len(s["sites"]) for s in scans), "direct calls",
          len(raw), "mutations rejected")


if __name__ == "__main__":
    main()
