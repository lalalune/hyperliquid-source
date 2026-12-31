"""Place all twelve tracker field objects with their target code withheld."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-011-node115-bridge-identity-batch-10"
spec = importlib.util.spec_from_file_location("fields", PREV / "verify.py")
fields = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fields)
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

# Caller, first tracker call and the inline dvs key's LEA, all original ELF VAs.
PARENTS = [(0x291e600, 0x291e8e5, 0x291e882),
           (0x44d2370, 0x44d2658, 0x44d25f5),
           (0x5afb950, 0x5afbc35, 0x5afbbd2)]


def relative(data, pos):
    return pos + 4 + struct.unpack_from("<i", data, pos)[0]


def identify(text, base, rodata, robase, bounds):
    def at(va, length):
        require(base <= va <= base + len(text) - length, "outside text")
        return text[va-base:va-base+length]

    def edge(start, offset, opcode=0xe8):
        site = start + offset
        require(site + 5 <= bounds[start] and at(site, 1)[0] == opcode, "edge type")
        dest = base + relative(text, site - base + 1)
        require(dest in bounds, "edge destination")
        return dest

    def names(start):
        # String argument sites with RIP-relative rsi and immediate edx.
        body = at(start, bounds[start] - start)
        literals = {}
        for i in range(len(body) - 11):
            if body[i:i+3] != b"\x48\x8d\x35" or body[i+7] != 0xba:
                continue
            pos = start + relative(body, i+3) - robase
            size = struct.unpack_from("<I", body, i+8)[0]
            require(0 <= pos <= len(rodata) - size, "literal extent")
            literals[start+i] = rodata[pos:pos+size].decode("ascii")
        return literals

    # Discover the wrappers from the parent calls. No wrapper address,
    # string binding or value destination is imported from batch 10.
    sites = {}
    for parent, first, _ in PARENTS:
        for i, delta in enumerate((0, 28, 84, 112)):
            wrapper = edge(parent, first + delta - parent)
            require(bounds[wrapper] == wrapper + 92, "wrapper extent")
            sites[parent, i] = wrapper
            text[wrapper-base:wrapper-base+92] = bytes(92)
    require(len(set(sites.values())) == 12, "duplicate wrapper")

    def tracker(start, length):
        path = [start]

        def follow(off, opcode=0xe8):
            path.append(edge(path[-1], off, opcode))
            return path[-1]

        payload = follow(0x212 if length == 585 else 0x221)
        size = bounds[payload] - payload
        require(size in (2120, 2320), "container")
        child = follow(0x382 if size == 2120 else 0x3aa)
        keys = list(names(child).values())
        if length == 585:
            if keys == ["qst", "N", "Q", "vts"]:
                require(list(names(follow(0x11f)).values()) == ["destination", "usd"],
                        "withdrawal payload")
                return 0, path, keys
            require(keys == ["qst", "N", "vts", "Q"], "withdrawal vote")
            return 1, path, keys
        require(keys == ["qst", "N", "vts"], "validator keys")
        follow(0x23a)
        follow(0x2e5 if size == 2120 else 0x305)
        leaf = follow(0xd4) if size == 2120 else follow(0xe2, 0xe9)
        require(list(names(leaf).values()) == ["vks", "hvs"], "vote maps")
        if at(leaf + 0x101, 4) == bytes.fromhex("486bf968"):  # imul rdi,rcx,104
            return 2, path, keys
        require(at(leaf + 0xff, 4) == bytes.fromhex("48c1e205"), "shl rdx,5")
        return 3, path, keys

    results = []
    for parent, _, dvs in PARENTS:
        string = edge(parent, 0x89)
        require(names(parent)[dvs] == "dvs", "parent key")
        pool = base + relative(text, dvs+3-base)
        schema = "dvslfdwithdrawal_signatureswithdrawal_finalized_votesfinished_withdrawal_to_time"
        schema += "validator_set_signaturesvalidator_set_finalized_votesbal"
        require(rodata[pool-robase:pool-robase+len(schema)] == schema.encode(), "key pool")
        found = {}
        for start, end in bounds.items():
            if end - start not in (585, 600) or not base <= start < end <= base + len(text):
                continue
            if at(start + 0x94, 1) != b"\xe8" or edge(start, 0x94) != string:
                continue
            if list(names(start).values()) != ["name", "hsc", "i"]:
                continue
            i, path, keys = tracker(start, end-start)
            require(i not in found, "ambiguous tracker")
            found[i] = path, keys
        require(len(found) == 4, "incomplete family")
        for i, field in enumerate(fields.FIELDS):
            path, keys = found[i]
            bindings = dict(literal=pool + schema.index(field), string=string, tracker=path[0])
            results.append(dict(field=field, start=sites[parent, i], parent=parent, pool=pool,
                                bindings=bindings, tracker_path=path, child_keys=keys))
    return results


def place(body, rows, va, symbols):
    output = bytearray(body)
    for row in rows:
        off = row["offset"]
        require(output[off:off+4] == bytes(4), "nonempty object field")
        displacement = symbols[row["role"]] + row["addend"] - (va + off)
        struct.pack_into("<i", output, off, displacement)
    return bytes(output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == fields.SHA, "artifact digest")
    secs = {s["name"]: s for s in sections(image)}
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}

    def section(name):
        s = secs[name]
        return image[s["offset"]:s["offset"]+s["size"]], s["address"]

    text, base = section(".text")
    predictions = identify(bytearray(text), base, *section(".rodata"), bounds)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        compiled = fields.compile_fields(Path(tmp))
    require(b"".join(b for b, _ in compiled.values()) == (PREV / "bodies.bin").read_bytes(),
            "object drift")
    output = bytearray()
    for rec in predictions:
        start, bindings = rec["start"], rec["bindings"]
        body, rows = compiled[rec["field"]]
        placed = place(body, rows, start, bindings)
        original = text[start-base:bounds[start]-base]
        result = compare(placed, original, [])
        require(result["raw_equal"], f"placement failed at {start:#x}")
        for role in bindings:
            shifted = {**bindings, role: bindings[role]+1}
            require(place(body, rows, start, shifted) != original, "wrong binding undetected")
        sibling, = [r for r in predictions if r["parent"] == rec["parent"]
                    and r["field"] != rec["field"] and r["field"].split("_")[0] ==
                    rec["field"].split("_")[0]]
        wrong = dict(bindings, tracker=sibling["bindings"]["tracker"])
        require(place(body, rows, start, wrong) != original, "sibling alias undetected")
        rec.update(end=bounds[start], placed_offset=len(output), placed_sha256=digest(placed),
                   source_sha256=digest(body), comparison=result, shifts_rejected=3,
                   sibling_rejected=True)
        output.extend(placed)
    report = dict(sha256=fields.SHA, withheld_bytes=1104, functions=predictions)
    for path, data in [(HERE / "placed.bin", output),
                       (HERE / "records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name + " drift")
    print(fields.SHA, "12/12 raw equal, 1104 bytes, 36 shifts and 12 sibling aliases rejected")


if __name__ == "__main__":
    main()
