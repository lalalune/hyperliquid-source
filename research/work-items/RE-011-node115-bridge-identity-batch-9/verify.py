"""Resolve the retained #115 bridge tuple objects from their call contexts."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

ABI = HERE.parent / "RE-001-i3917-bridge-abi-and-state-serialize"
BATCH = HERE.parent / "RE-011-node115-bridge-identity-batch-{}"
spec = importlib.util.spec_from_file_location("cleanup", str(BATCH).format(4) + "/verify.py")
cleanup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cleanup)
SITES = {
    0x44e6980: [0x452642d, 0x4526571, 0x452671e],
    0x44e6c40: [0x4526c36],
    0x44e82d0: [0x45262db],
    0x44e96a0: [0x452688b],
}
GOT = {"_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635de30,
       "encode_abi": 0x169e350, "handle_alloc_error": 0x141e251,
       "panic_in_cleanup": 0x1680cab}


def classify(body, row):
    """Use only the unplaced object's instructions around a zero RELA field."""
    off = row["offset"]
    pre, post = body[:off], body[off + 4:]
    require(row["addend"] == -4 and row["width"] == 4, "RELA format")
    if row["kind"] == 9:
        require(pre.endswith(b"\xff\x15"), "indirect call")
        if post.startswith(bytes.fromhex("4885c00f84")):  # test rax,rax / je
            return "_rjem_malloc"
        if pre.endswith(bytes.fromhex("4c89f74889deff15")):  # result and token slice
            return "encode_abi"
        if pre.endswith(bytes.fromhex("31d2ff15")):  # flags = 0
            return "_rjem_sdallocx"
        if pre[-12:-6] == bytes.fromhex("bf08000000be"):  # align 8 and size
            return "handle_alloc_error"
        if pre[-4] == 0xeb and post.startswith(bytes.fromhex("4989c6")):
            return "panic_in_cleanup"
    elif row["kind"] == 4:
        require(pre.endswith(b"\xe8"), "direct call")
        if pre.endswith(bytes.fromhex("4c89f7e8")) and not post:
            return "_Unwind_Resume"
        if pre.endswith(bytes.fromhex("498d77184889e7e8")):
            return "messages"
        if post.startswith((bytes.fromhex("4c89ffeb"), bytes.fromhex("4d89efeb"))):
            return "recursive"  # advance iterator, loop
        if post.startswith(b"\xeb"):
            return "vector"  # complete Vec then resume
        if post.startswith(b"\xbe"):
            return "outer"  # partial token then release allocation
    raise ValueError(f"unclassified call at +{off:#x}")


def bindings(read, secs, bounds, function):
    result = {}
    got = secs[".got"]
    rela = list(struct.iter_unpack("<QQq", read(".rela.dyn")))
    for name, entry in GOT.items():
        slot, = [va for va, kind, add in rela if kind == 8 and add == entry
                 and got["address"] <= va < got["address"] + got["size"]]
        result[name] = slot
    for batch, keys in [(6, ("outer", "vector", "recursive", "update")), (8, ("messages",))]:
        prior = json.loads((Path(str(BATCH).format(batch)) / "records.json").read_bytes())
        require(prior["sha256"] == cleanup.SHA, "helper provenance")
        for key in keys:
            rec = prior["functions"][key]
            start = rec["start"]
            require(start not in SITES and bounds[start] == rec["end"]
                    and digest(function(start)) == rec["placed_sha256"], "helper mismatch")
            result[key] = start
        if batch == 6:
            # The matched update object identifies the same cleanup/unwind family.
            for row in prior["functions"]["update"]["relocations"]:
                key = row["binding"]
                if key in (*GOT, "_Unwind_Resume", "outer", "vector", "recursive"):
                    pos = row["offset"]
                    dest = result["update"] + pos + 4 + struct.unpack_from(
                        "<i", function(result["update"]), pos)[0]
                    require(result.setdefault(key, dest) == dest, "update call")
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true", help="also rebuild the upstream harnesses")
    args = parser.parse_args()
    if args.rebuild:
        subprocess.run([sys.executable, "-B", str(ABI / "verify.py"), "--rebuild"], check=True)
    obj = (ABI / "bodies.bin").read_bytes()
    records = (ABI / "records.json").read_bytes()
    require(digest(obj) == "bc02f86ca4ebaa1114e6fe843e3c30674097b91ba66b524f6a162c61adccba77"
            and digest(records) == "d69cb4017d027b60d7d828a764b6edf73fec6cd02c01eb7186bc0cbff03a4df4",
            "source packet drift")
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == cleanup.SHA, "target digest")
    secs = {s["name"]: s for s in sections(image)}
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}

    def read(name):
        s = secs[name]
        return image[s["offset"]:s["offset"] + s["size"]]

    text, base = read(".text"), secs[".text"]["address"]

    def function(va):
        require(base <= va < bounds[va] <= base + len(text), "text bounds")
        return text[va - base:bounds[va] - base]

    symbols = bindings(read, secs, bounds, function)
    report = dict(sha256=cleanup.SHA, object_sha256=digest(obj), bindings=symbols,
                  relative_addends=GOT, functions=[])
    output = bytearray()
    for rec in json.loads(records)["records"]:
        if rec["harness"] != "harness_abi":
            continue
        va, size, offset = rec["start"], rec["size"], rec["source_offset"]
        require(bounds[va] == rec["end"] == va + size, "FDE extent")
        for site in SITES[va]:
            require(0x4526230 <= site <= bounds[0x4526230] - 5 and text[site - base] == 0xe8
                    and site + 5 + struct.unpack_from("<i", text, site + 1 - base)[0] == va,
                    "dispatcher edge")
        body = obj[offset:offset + size]
        require(digest(body) == rec["source_body_sha256"], "object digest")
        rows = [dict(r, binding=classify(body, r)) for r in rec["relocations"]]
        placed = cleanup.place(body, rows, va, symbols)
        target = function(va)
        raw, final = compare(body, target, rows), compare(placed, target, [])
        require(raw == rec["comparison"] and final["raw_equal"], "placement mismatch")
        for i, row in enumerate(rows):
            shifted = rows.copy()
            shifted[i] = dict(row, addend=0)
            require(cleanup.place(body, shifted, va, symbols) != target, "shift undetected")
        for key, alias in [("recursive", "outer"), ("_rjem_malloc", "_rjem_sdallocx")]:
            wrong = {**symbols, key: symbols[alias]}
            require(cleanup.place(body, rows, va, wrong) != target, "alias undetected")
        bad = bytearray(body)
        bad[0] ^= 1
        require(not compare(bad, target, rows)["relocation_qualified"], "opcode change missed")
        report["functions"].append(dict(
            id=rec["id"], start=va, end=bounds[va], callers=SITES[va],
            object_offset=offset, object_sha256=digest(body), placed_offset=len(output),
            placed_sha256=digest(placed), relocations=rows, object_comparison=raw,
            comparison=final, shifts_rejected=len(rows), aliases_rejected=2, opcode_rejected=True))
        output.extend(placed)
    require(len(output) == 1654 and {r["start"] for r in report["functions"]} == SITES.keys(),
            "coverage")
    for path, data in [(HERE / "placed.bin", output),
                       (HERE / "records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name + " drift")
    print(f"{cleanup.SHA} 4 full FDEs, 1654 placed bytes equal, 52 shifts, 8 aliases, 4 flips rejected")


if __name__ == "__main__":
    main()
