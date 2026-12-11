"""Check the state-export command extractors against the file-backed #115 ELF."""
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from freeze_snapshot_115 import SHA256, TARGET, fixed, read_va, rip_target


def target(data, address, opcode, expected):
    prefix = bytes.fromhex(opcode)
    actual = rip_target(data, address, prefix, len(prefix) + 4)
    if actual != expected:
        raise ValueError(f"{address:#x} resolved to {actual:#x}, expected {expected:#x}")


def field(data, address, name, helper):
    location = rip_target(data, address, bytes.fromhex("488d35"), 7)
    fixed(data, address + 7, "ba" + len(name).to_bytes(4, "little").hex())
    if read_va(data, location, len(name)) != name:
        raise ValueError(f"field name changed at {location:#x}")
    target(data, address + 15, "e8", helper)


def main():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("node #115 target digest differs")
    # Name comparisons use two constant fragments per command.
    for address, blob in [(0x4561e0, b"compute-l4-snaps"), (0x456560, b"hots"),
                          (0x4538e0, b"compute-referrer"), (0x4535c0, b"-referrer-states")]:
        if read_va(data, address, len(blob)) != blob:
            raise ValueError(f"command name mismatch at {address:#x}")
    for instr, prefix, const in [(0x5654e98, "660f740d", 0x456560),
                                 (0x5654ea0, "660f7405", 0x4561e0),
                                 (0x5654f91, "660f740d", 0x4535c0),
                                 (0x5654f99, "660f7405", 0x4538e0)]:
        target(data, instr, prefix, const)
    for fields in [(0x5654ec8, 0x5654ef2), (0x5654fc1, 0x5655541)]:
        field(data, fields[0], b"abci-state-fln", 0x4e4ca30)
        field(data, fields[1], b"out-fln", 0x4e4ca30)
    for address, dest in [(0x5654edf, 0x5655b30), (0x5654f09, 0x5655b3d),
                          (0x5654fd8, 0x5655aef), (0x5655558, 0x5655b61)]:
        fixed(data, address - 3, "4885c0")
        target(data, address, "0f84", dest)
    target(data, 0x565501a, "e9", 0x5655541)
    field(data, 0x5654f2b, b"include-users", 0x4e4c8e0)
    field(data, 0x5654f41, b"include-trigger-orders", 0x4e4c8e0)
    fixed(data, 0x5654f75, "48c7030d00000040886b38884339")
    fixed(data, 0x5655701, "48c7030c000000")
    print("node #115 state export: 2 command tags, 4 required path reads, 2 presence flags")


if __name__ == "__main__":
    main()
