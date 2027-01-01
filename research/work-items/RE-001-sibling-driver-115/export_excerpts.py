"""Regenerate the packet's verbatim disassembly excerpts.

Run from anywhere; the script resolves the repository root from its own
location and invokes objdump with the canonical relative binary path,
so the objdump header embeds exactly ``work/hl-node-115.bin`` (an
absolute or otherwise different path would change the header bytes).
"""

import subprocess
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY = "work/hl-node-115.bin"
WINDOWS = [
    ("0x5f140c0", "0x5f14179", "function_0x5f140c0.txt"),
    ("0x5f14090", "0x5f140b8", "function_0x5f14090.txt"),
    ("0x5f127b0", "0x5f127f6", "function_0x5f127b0.txt"),
    ("0x5f127f6", "0x5f12833", "function_0x5f127f6.txt"),
    ("0x605e860", "0x605e89e", "function_0x605e860.txt"),
]


def main():
    for start, stop, name in WINDOWS:
        if int(name.split("_0x")[1].split(".")[0], 16) != int(start, 16):
            raise ValueError("excerpt name %s does not match start %s" % (name, start))
        proc = subprocess.run(
            ["objdump", "-d", "--start-address=%s" % start,
             "--stop-address=%s" % stop, BINARY],
            cwd=REPO_ROOT, capture_output=True, text=True,
        )
        if proc.returncode != 0:
            print(proc.stderr, file=sys.stderr)
            return 1
        out = PACKET_DIR / name
        out.write_text(proc.stdout)
        print("wrote %s (%d bytes)" % (out, len(proc.stdout)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
