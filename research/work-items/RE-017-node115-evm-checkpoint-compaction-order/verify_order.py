"""Verify the two ordinary return paths from RocksDB compaction to marker publication."""
from hashlib import sha256
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from freeze_snapshot_115 import SHA256, TARGET, fixed, relative_relocations, rip_target


def verify_path(data, slots, zeroes, compact_call, marker_call, selector, calls, branches):
    fixed(data, zeroes, "31f631d231c94531c0")
    for address, symbol_slot, target in [
        (compact_call, 0x64e6f68, 0x5d34700), (marker_call, 0x64e09e0, 0x1505a50),
    ]:
        if rip_target(data, address, bytes.fromhex("ff15"), 6) != symbol_slot or slots[symbol_slot] != target:
            raise ValueError(f"unexpected relocated call at {address:#x}")
    fixed(data, selector, "be02000000")
    # Inspect every normal control transfer from the instruction following
    # compaction up to the marker call. Both conditional joins stay inside.
    objdump = shutil.which("gobjdump") or shutil.which("objdump")
    text = subprocess.check_output([objdump, "-d", "-w", "-Mintel",
        f"--start-address={compact_call+6:#x}", f"--stop-address={marker_call:#x}", TARGET], text=True)
    decoded = []
    for line in text.splitlines():
        match = re.match(r"\s*([a-f0-9]+):\s+((?:[a-f0-9]{2} )+)\s*(\S+)\s*(.*)", line)
        if match:
            address, raw, mnemonic, operands = match.groups()
            decoded.append((int(address,16), len(bytes.fromhex(raw)), mnemonic, operands))
    cursor = compact_call + 6
    observed_calls, observed_branches = [], []
    for address, length, mnemonic, operands in decoded:
        if cursor != address:
            raise ValueError("gap in instruction coverage")
        cursor += length
        if mnemonic == "call" or mnemonic.startswith("j"):
            destination = int(operands.split()[0], 16)
            if mnemonic == "call":
                observed_calls.append((address, destination))
            else:
                observed_branches.append((address, mnemonic, destination))
        elif mnemonic.startswith(("ret", "loop")):
            raise ValueError("unexpected transfer")
    if cursor != marker_call or observed_calls != calls or observed_branches != branches:
        raise ValueError("normal compaction-to-marker path differs")


def main():
    data = TARGET.read_bytes()
    if sha256(data).hexdigest() != SHA256:
        raise ValueError("unexpected target")
    slots = relative_relocations(data)
    fixed(data, 0x5d34741, "4c8b8f30020000")
    fixed(data, 0x5d347b4, "41ffd1")
    verify_path(data, slots, 0x2ad9655, 0x2ad965e, 0x2ad9768, 0x2ad9741,
                [(0x2ad9669,0x5c842e0),(0x2ad96a4,0x5c84210),(0x2ad9724,0x25d3e50),(0x2ad9749,0x1696b90)],
                [(0x2ad96b9,"jne",0x2ad96f7),(0x2ad96ff,"je",0x2ad9705)])
    verify_path(data, slots, 0x2cb10e5, 0x2cb10ee, 0x2cb11e8, 0x2cb11c7,
                [(0x2cb10f9,0x5c842e0),(0x2cb1131,0x5c84210),(0x2cb11ad,0x25d3e50),(0x2cb11cf,0x1696b90)],
                [(0x2cb1143,"jne",0x2cb117b),(0x2cb1183,"je",0x2cb1189)])
    print("two compaction-to-marker paths, four forward branches, two resolved C/file helper slots")


if __name__ == "__main__":
    main()
