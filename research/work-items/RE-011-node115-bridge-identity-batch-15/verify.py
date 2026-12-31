"""Predict Bridge2 state relocations with all three parent FDEs withheld."""
import argparse
from collections import defaultdict
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-011-node115-bridge-identity-batch-14"
spec = importlib.util.spec_from_file_location("state", BASE / "verify.py")
state = importlib.util.module_from_spec(spec)
spec.loader.exec_module(state)
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

POOL = ("eth_id_to_deposit_votes", "finished_deposits_data", "dvp", "dvs", "lfd",
        "withdrawal_signatures", "withdrawal_finalized_votes", "finished_withdrawal_to_time",
        "validator_set_signatures", "validator_set_finalized_votes", "bal", "oaw")
PRUNED = "last_pruned_deposit_block_number"
# The other serializers pass names to shared integer and boolean wrappers.
# Each tuple gives the external FDE length and the LEA and call offsets.
WITNESSES = {
    1066: (1582, [("balance", "bridge2_withdraw_fee", 0x40d, 0x41f),
                  ("oaw", "perform_auto_deleveraging", 0x3bd, 0x3cf)]),
    1076: (1561, [("balance", "bridge2_withdraw_fee", 0x3df, 0x3f3),
                  ("oaw", "perform_auto_deleveraging", 0x389, 0x39d)]),
    1088: (679, [("balance", "total_spot_fees_collected", 0x1fd, 0x20f),
                 ("pruned", "referral_bucket_millis", 0x1b9, 0x1cb),
                 ("oaw", "trials_disabled", 0x239, 0x24b)]),
}


def unique(items, role):
    items = list(items)
    require(len(items) == 1, f"{role} candidates: {[hex(x) for x in items]}")
    return items[0]


def predict(text, base, rodata, robase, bounds, length):
    groups = defaultdict(list)
    for start, end in bounds.items():
        if base <= start < end <= base + len(text):
            groups[end-start].append(start)

    def size(a):
        return bounds.get(a, a) - a

    def relative(at):
        return at + 4 + struct.unpack_from("<i", text, at-base)[0]

    def call(a, off):
        if size(a) >= off+5 and text[a+off-base] == 0xe8:
            dest = relative(a+off+1)
            if dest in bounds:
                return dest
        return 0

    def string(a, off):
        i = a+off-base
        if size(a) >= off+7 and text[i:i+3] in (b"\x48\x8d\x35", b"\x48\x8d\x05", b"\x48\x8d\x15"):
            return relative(a+off+3)
        return 0

    def has(a, off, name):
        i = string(a, off)-robase
        return i >= 0 and rodata.startswith(name.encode(), i)

    def find(n, label, check):
        return unique((a for a in groups[n] if check(a)), label)

    wide = length == 1076
    compound = 2320 if wide else 2120
    # r, c, b, i, a form the outlined role field. The integer writer
    # distinguishes its three monomorphs, even for equal map writer lengths.
    role = find(407, "role", lambda a: all(has(a, off, key) for off, key in
                [(0x24, "r"), (0x69, "c"), (0xb0, "b"), (0x104, "i"), (0x141, "a")])
                and size(call(a, 0x12a)) == {1066: 626, 1076: 405, 1088: 658}[length])
    key, header, array, integer = [call(role, off) for off in (0x33, 0x55, 0xed, 0x12a)]
    require(len(set([0, key, header, array, integer])) == 5 and call(role, 0x167) == integer
            and call(role, 0x9b) == header and all(call(role, off) == key for off in
            (0x78, 0xbf, 0x113, 0x150)), "role writer edges")
    funcs = dict(role=role, key=key, map=header, array=array)

    lfd = find(338 if length == 1066 else 339, "lfd",
               lambda a: call(a, 0x2c) == key and has(a, 0x14, "lfdwithdrawal_signatures"))
    funcs["lfd"] = lfd
    pool = string(lfd, 0x14) - sum(map(len, POOL[:4]))
    require(rodata.startswith("".join(POOL).encode(), pool-robase), "state field group")
    names = {}
    for name in POOL:
        names[name] = pool
        pool += len(name)
    # Exclude the accidental dvp + dvs prefix in each schema pool.
    require(rodata.count(b"Timedatedvpd") == 1 and rodata.count(PRUNED.encode()) == 1, "unique keys")
    names["dvpd"] = robase + rodata.index(b"Timedatedvpd") + len(b"Timedate")
    names[PRUNED] = robase + rodata.index(PRUNED.encode())
    for label, field in zip(["ws", "wv", "wd", "vs", "vv"], POOL[5:10]):
        n, lea, site = (298, 0x1e, 0x36) if label == "wd" else (92, 0x11, 0x23)
        funcs[label] = find(n, label, lambda a: string(a, lea) == names[field] and call(a, site) == key)
    if length != 1088:
        funcs["pruned"] = find(145, "pruned", lambda a: string(a, 0x1e) == names[PRUNED]
                               and call(a, 0x36) == key and call(a, 0x4f) == integer)

    witness_length, refs = WITNESSES[length]
    witness = find(witness_length, "outside caller", lambda a: all(
        has(a, lea, name) and call(call(a, site), 0x30 if label == "oaw" else 0x2d) == key
        for label, name, lea, site in refs))
    for label, _, _, site in refs:
        funcs[label] = call(witness, site)
        if label != "oaw":
            require(call(funcs[label], 0x43) == integer, "integer writer")

    funcs["eth"] = find(645, "eth", lambda a: call(a, 0x34) == header and call(a, 0x66) == array
                        and call(a, 0x94) == key and has(a, 0x85, "name") and has(a, 0xc2, "hsc")
                        and size(call(a, 0x248)) == (2336 if wide else 2120))
    arr = 0x9f if wide else (0xa9 if length == 1088 else 0xa8)
    search = 0x218 if wide else 0x213
    item = 0x3aa if wide else 0x382
    funcs["pairs"] = find(compound, "pairs", lambda a: call(a, arr) == array
                          and size(call(a, search)) == 553 and size(call(a, item)) in (429, 403, 424))
    funcs["dvs"] = find(219, "dvs", lambda a: size(call(a, 0xcd)) == compound
                        and call(call(a, 0xcd), arr) == array
                        and size(call(call(a, 0xcd), search)) == 552
                        and size(call(call(a, 0xcd), 0x2e5 if wide else 0x2c3)) == 357)
    funcs["dvp"] = find(679, "dvp", lambda a: call(a, 0x9f) == array
                        and call(a, 0x150) == call(a, 0x1ae) and size(call(a, 0x1f1)) == 446)
    growth, failure = [call(lfd, off) for off in ((0xe2, 0x141) if length == 1066 else (0xe4, 0x142))]
    require((size(growth), size(failure)) == (233, 142), "buffer helpers")
    if length == 1066:
        offsets, expected = (0xb7, 0x10c, 0x160, 0x1db), [growth, failure, growth, failure]
    else:
        offsets, expected = (0x94, 0x123, 0x16d, 0x193), [growth, growth, failure, failure]
    funcs["dvpd"] = find(486 if length == 1066 else 417, "dvpd",
                         lambda a: [call(a, off) for off in offsets] == expected)
    return dict(functions=funcs, names=names, outside_caller=witness, integer=integer,
                growth=growth, failure=failure, pair_item=call(funcs["pairs"], item),
                dvs_container=call(funcs["dvs"], 0xcd))


def place(body, rows, start, dest):
    out = bytearray(body)
    for row, d in zip(rows, dest):
        off = row["offset"]
        require(out[off:off+4] == bytes(4), "unlinked field")
        struct.pack_into("<i", out, off, d + row["addend"] - (start + off))
    return bytes(out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == state.SHA, "artifact digest")
    secs = {s["name"]: s for s in sections(image)}
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}

    def load(name):
        s = secs[name]
        return s["address"], image[s["offset"]:s["offset"] + s["size"]]

    base, text = load(".text")
    robase, rodata = load(".rodata")
    # The parents supply neither bytes nor frame records to the search.
    withheld, search = bytearray(text), dict(bounds)
    for start, size, _, _ in state.CASES:
        require(search.pop(start) == start + size, "FDE extent")
        withheld[start-base:start-base+size] = bytes(size)
    withheld = bytes(withheld)
    old = json.loads((BASE / "records.json").read_text())["records"]
    old = {r["start"]: r for r in old}
    objects = (BASE / "bodies.bin").read_bytes()

    records, placed = [], bytearray()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for start, size, feature, _ in state.CASES:
            body, rows = state.compile_state(Path(tmp), size, feature)
            at = old[start]["source_offset"]
            require(body == objects[at:at+size], "batch 14 object drift")
            found = predict(withheld, base, rodata, robase, search, size)
            dest = [(found["names"] if r["kind"] == 2 else found["functions"])[r["role"]] for r in rows]
            linked = place(body, rows, start, dest)
            # The parent is read here for the first time, after prediction.
            target = text[start-base:start-base+size]
            result = compare(linked, target, [])
            require(result["raw_equal"], f"{start:#x} raw comparison")
            for i in range(len(rows)):
                bad = dest[:i] + [dest[i] + 8] + dest[i+1:]
                require(place(body, rows, start, bad) != target, "undetected shift")
            for off in range(size):
                bad = bytearray(linked)
                bad[off] ^= 1
                require(not compare(bytes(bad), target, [])["raw_equal"], "undetected flip")
            back = bytearray(linked)
            for r in rows:
                back[r["offset"]:r["offset"]+4] = bytes(4)
            require(back == body, "placement is not reversible")
            records.append(dict(
                start=start, end=start+size, feature=feature, source_offset=len(placed),
                object_sha256=digest(body), placed_sha256=digest(linked), target_sha256=digest(target),
                placements=[dict(offset=r["offset"], kind=r["kind"], addend=r["addend"], role=r["role"],
                                 destination=d) for r, d in zip(rows, dest)],
                witnesses={k: found[k] for k in ("outside_caller", "integer", "growth", "failure",
                                                 "pair_item", "dvs_container")},
                comparison=result, shifts_rejected=len(rows), flips_rejected=size))
            placed.extend(linked)
    report = dict(sha256=state.SHA, flags=state.FLAGS, withheld=[c[0] for c in state.CASES], records=records)
    for path, data in [(HERE / "placed.bin", bytes(placed)),
                       (HERE / "records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name + " drift")
    fields = sum(len(r["placements"]) for r in records)
    print(state.SHA, f"3/3 raw equal, {len(placed)} bytes, {fields} predicted fields, "
          f"{fields} shifts and {len(placed)} flips rejected")


if __name__ == "__main__":
    main()
