#!/usr/bin/env python3
"""Check the node #115 facts behind the README. Static: the target is only read."""
import hashlib
import pathlib
import re
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Indices (tag - 0x86) whose bodies src/hl-node/src/l1_action_body.rs builds.
COVERED = [2, 3, 4, 6, 12, 14, 15, 18, 19, 26, 35, 36, 37, 38, 39, 64, 65, 66]
# 0x36c3000 indexes 0x79acd0: 0x36c3024 returns true (not exempt, expiry set).
EXEMPT_TABLE, TRUE = 0x79ACD0, 0x36C3024
# 0x36c5350 indexes 0x79b290: 0x36c5382 is the L1 pad that calls 0x36aaf10.
SIGNER_TABLE, PAD = 0x79B290, 0x36C5382
NAMED = ROOT / "research/work-items/RE-005-node115-action-named-wire/named.tsv"
NAMED_MANIFEST = NAMED.parent / "MANIFEST.sha256"
SOURCE = ROOT / "src/hl-node/src/l1_action_body.rs"


def entry(data, at, base, index):
    return base + struct.unpack_from("<i", data, at(base) + 4 * index)[0]


def check(data, at) -> list[str]:
    bad = []
    for i in COVERED:
        if entry(data, at, EXEMPT_TABLE, i) != TRUE:
            bad.append(f"index {i}: 0x79acd0 does not return true")
        if entry(data, at, SIGNER_TABLE, i) != PAD:
            bad.append(f"index {i}: 0x79b290 does not select the L1 pad")
    return bad


def main() -> int:
    image = x86_115.load_image()
    data, at = image.blob, image.offset
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    for start in (0x36C3000, 0x36C5350, 0x36AAF10):
        image.exact_fde(start)
    if bad := check(data, at):
        sys.exit("\n".join(bad))
    pinned = {line.split()[1].rsplit("/", 1)[-1]: line.split()[0] for line in NAMED_MANIFEST.read_text(encoding="utf-8").splitlines()}
    if hashlib.sha256(NAMED.read_bytes()).hexdigest() != pinned.get("named.tsv"):
        sys.exit("named.tsv differs from its packet manifest")
    rows = [line.split("\t") for line in NAMED.read_text(encoding="utf-8").splitlines()[1:]]
    for i in COVERED:
        if sorted(r[2] for r in rows if int(r[0]) == i) != ["0", "3"]:
            sys.exit(f"index {i}: named.tsv lacks cases 0 and 3")
    # Later packets (RE-012-i11358-send-signed-l1-bodies-wave2) add indices;
    # these 18 must stay covered.
    m = re.search(r"pub const COVERED: \[usize; (\d+)\] = \[([0-9,\s]+)\];", SOURCE.read_text(encoding="utf-8"))
    covered = [int(x) for x in m[2].split(",") if x.strip()] if m else []
    if not set(COVERED) <= set(covered) or int(m[1]) != len(covered):
        sys.exit("COVERED in l1_action_body.rs differs")
    changed = bytearray(data)
    controls = 0
    for base in (EXEMPT_TABLE, SIGNER_TABLE):
        for i in COVERED:
            offset = at(base) + 4 * i
            changed[offset] ^= 1
            if len(check(changed, at)) != 1:
                sys.exit(f"a changed byte at {offset:#x} was not reported once")
            changed[offset] ^= 1
            controls += 1
    print(
        f"{len(COVERED)} covered indices: 0x79acd0 returns true and 0x79b290 selects the L1 pad 0x36c5382; "
        f"3 FDE starts exact; named.tsv matches its manifest with cases 0 and 3 for each; "
        f"{controls} changed table bytes are each reported once"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
