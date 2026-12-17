"""Bind the caller's two active cutoffs and the two selected first-word stores."""
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from freeze_snapshot_115 import SHA256, TARGET, fixed, rip_target


def main():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("unexpected node artifact")
    for address, encoded in [
        (0x2af7400, "660f1083d0020000"), (0x2af7408, "660f11842488000000"),
        (0x2af7411, "48c784248000000001000000"), (0x2af7425, "488d942480000000"),
        (0x2af743a, "488b8424680100004885c0741c"),
        (0x2af7459, "498b06488983d0020000"),
        (0x2af7463, "488b8424800100004885c0747e"),
        (0x2af74cb, "84c04c0f4efd4883c54048ffcb75d6"),
        (0x2af74da, "498b07488b5c2460488983d8020000"),
    ]:
        fixed(data, address, encoded)
    for address, target in [(0x2af7435, 0x2af6580), (0x2af74c6, 0x26a7880)]:
        if rip_target(data, address, bytes.fromhex("e8"), 5) != target:
            raise ValueError(f"unexpected call at {address:#x}")
    print("both owner words feed the bounds record; empty vectors skip their respective stores")


if __name__ == "__main__":
    main()
