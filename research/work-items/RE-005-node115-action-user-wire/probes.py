"""Compare both struct modes and both data encodings against #115's 20 typed pairs."""
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-action-signing"))
import verify as signing

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require = signing.require
IDS = (0, 15, 16, 0x100, (1 << 256) - 1)
NONCES = (127, 128, 256, 65536, (1 << 64) - 1)


def capture(oracle):
    specs = signing.layouts()
    names = signing.rows(HERE.parent / "action-wire-variant-dispatch-crosswalk-115/crosswalk.tsv")
    methods = signing.rows(HERE.parent / "action-wire-variant-methods-115/arms.tsv")
    output = []
    for row in methods:
        if row["observed_arm_class"] != "indirect-call":
            continue
        index = int(row["index"])
        variant = names[index]["rust_variant"]
        name = {"ApproveAgent3": "ApproveAgent", "Withdraw3": "Withdraw"}.get(variant, variant)
        for case, (chain_id, nonce) in enumerate(zip(IDS, NONCES, strict=True)):
            wire, hashes = [], []
            for multi in (False, True):
                wrapper, cid, fields = specs[name, multi]
                buf, objects = signing.record(cid, fields, case)
                buf[cid:cid+32] = chain_id.to_bytes(32, "little")
                stamp, = (fields[k] for k in ("nonce", "time") if k in fields)
                require(stamp[0] == "uint64", "timestamp layout")
                struct.pack_into("<Q", buf, stamp[1], nonce)
                if not multi:
                    for named in (False, True):
                        for human in (False, True):
                            wire.append(oracle.wire(index, buf, objects, named, human))
                    require(len(set(wire)) == (4 if index == 75 else 2), (name, case))
                    require(all(int(s[:2], 16) >> 4 == tag
                                for s, tag in zip(wire, (9, 9, 8, 8), strict=True)), name)
                hashes.append(oracle.wrapper(wrapper, buf, objects))
            require(hashes[0] != hashes[1], (name, case))
            output.append([index, case, *wire, *hashes])
    require(len(output) == 100, "incomplete typed inventory")
    return signing.table("index case array_bin array_hex map_bin map_hex standalone payload", output)


def main():
    print("RE-005-node115-action-user-wire", TARGET, flush=True)
    oracle = signing.Oracle(signing.model.load_image(expected=TARGET))
    expected = capture(oracle)
    path = HERE / "forms.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(expected, encoding="utf-8")
    require(path.read_text(encoding="utf-8") == expected, "wire or digest difference")
    print("PASS 400 serializations, 200 wrapper outputs", hashlib.sha256(expected.encode()).hexdigest())


if __name__ == "__main__":
    main()
