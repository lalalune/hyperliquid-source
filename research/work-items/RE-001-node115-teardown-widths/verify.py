"""Recheck the teardown ranges against the pinned ELF and existing raw sources."""
import csv
import hashlib
import json
from pathlib import Path

import capstone
from abci_preflight_result115 import read_va
from elf_index import sections
from fde_extents import fde_extents

HERE = Path(__file__).resolve().parent
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Half-open virtual address intervals around the new branch observations.
EXCERPTS = (
    (0x5d35070, 0x5d350bc), (0x5d350c0, 0x5d35145), (0x5d55986, 0x5d559b9),
    (0x5d50f72, 0x5d50f77), (0x5d51a05, 0x5d51a0a), (0x5d5a554, 0x5d5a55d),
    (0x5d5a757, 0x5d5a760), (0x5d5a771, 0x5d5a77a), (0x5d5aeaa, 0x5d5aebe),
    (0x5d5aefa, 0x5d5af0e), (0x5d5af46, 0x5d5af62), (0x5d5af6f, 0x5d5af7f),
    (0x5d5b033, 0x5d5b040), (0x5d5b061, 0x5d5b065),
)


def main():
    node = Path("artifacts/node/115/hl-node").read_bytes()
    if not (hashlib.sha256(node).hexdigest() == NODE):
        raise AssertionError()
    print("RE-001 foundation", NODE, "capstone", capstone.__version__)
    index = sections(node)
    frames = {r["start"]: r for r in fde_extents(node)[1] if r["section"] == ".text"}
    with open("research/byte-windows.json") as handle:
        entries = {r["start"]: r for r in json.load(handle)["windows"]}
    with (HERE / "review.tsv").open() as handle:
        rows = list(csv.DictReader(handle, delimiter="\t"))
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    previous = primary = size = total = 0
    seen = set()
    for row in rows:
        start, end, fde = (int(row[k], 16) for k in ("start", "end", "fde"))
        if not (previous <= start < end):
            raise AssertionError()
        previous = end
        frame, entry = frames[start], entries[start]
        if not (frame["fde"] == fde and frame["end"] == entry["end"] == end):
            raise AssertionError()
        if not (entry["component"] == "foundation"):
            raise AssertionError()
        body = read_va(node, index, start, end - start, True)
        if not (hashlib.sha256(body).hexdigest() == row["body_sha256"] == entry["target_body_sha256"]):
            raise AssertionError()
        source = entry["source"]
        with open(source["path"], "rb") as handle:
            handle.seek(source["offset"])
            if not (handle.read(len(body)) == body):
                raise AssertionError()
        decoded = 0
        for ins in decoder.disasm(body, start):
            if not (ins.address == start + decoded):
                raise AssertionError()
            decoded += ins.size
            for lo, hi in EXCERPTS:
                if lo <= ins.address < hi:
                    seen.add(lo)
                    print(f"{ins.address:#x} {ins.bytes.hex():<22} {ins.mnemonic} {ins.op_str}".rstrip())
        if not (decoded == len(body)):
            raise AssertionError()
        total += decoded
        if row["pull_requests"] != "-":
            primary += 1
            size += decoded
    if not ((primary, size, len(rows)) == (46, 20519, 51)):
        raise AssertionError()
    if not (seen == {lo for lo, _ in EXCERPTS}):
        raise AssertionError()
    print(primary, "primary FDE ranges,", size, "bytes")
    print(len(rows), "ranges including helpers and siblings,", total, "bytes, raw equality, no masks")


if __name__ == "__main__":
    main()
