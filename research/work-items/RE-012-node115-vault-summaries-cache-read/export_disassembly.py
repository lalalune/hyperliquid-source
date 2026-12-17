#!/usr/bin/env python3
"""Export the raw llvm-objdump windows cited by this packet (independent of Capstone and the interpreter).

    python3 research/work-items/RE-012-node115-vault-summaries-cache-read/export_disassembly.py

Window ends are computed from the FDE-bounded Capstone decode in verify.py, so every window starts and ends on
an instruction boundary inside one FDE.
"""
import hashlib
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify  # noqa: E402

# (title, first instruction VA, last instruction VA or None for the rest of the FDE)
WINDOWS = [
    ("vaultSummaries handler future (whole FDE)", 0x2969340, None),
    ("num_vaults boxed poll", 0x297EC20, 0x297ECFB),
    ("num_vaults inner poll (whole FDE)", 0x2979780, None),
    ("num_vaults LockId::track payload calls", 0x29D77E5, 0x29D77FC),
    ("num_vaults LockId::track tracked call", 0x29D7F8D, 0x29D7F95),
    ("num_vaults payload: vault table length", 0x2A36776, 0x2A3678B),
    ("get_len LockId::track payload calls", 0x29B87B5, 0x29B87CC),
    ("get_len LockId::track tracked call", 0x29B8F5D, 0x29B8F65),
    ("get_len payload: cached length under the cache lock", 0x2A42560, 0x2A42640),
    ("compute boxed poll (whole FDE)", 0x297F560, None),
    ("compute inner poll (whole FDE)", 0x2979C10, None),
    ("compute LockId::track bypass call", 0x29B1D31, 0x29B1D99),
    ("compute LockId::track tracked call", 0x29B2594, 0x29B25A2),
    ("compute payload: state lock and vault table iterator", 0x2A58040, 0x2A58395),
    ("compute payload: result", 0x2A58576, 0x2A58592),
    ("map collect: first entry and builder call", 0x2382FA0, 0x2383162),
    ("map collect: later entries", 0x2383365, 0x2383418),
    ("map collect: unwrap failure", 0x23834E8, 0x2383514),
    ("per-vault builder (whole FDE)", 0x2ED78C0, None),
    ("base unix_millis (whole FDE)", 0x1567990, None),
    ("update LockId::track bypass jump", 0x29D5B58, 0x29D5B6C),
    ("update LockId::track tracked call", 0x29D62D0, 0x29D62D3),
    ("update payload: write lock, replace, unlock", 0x2A5C2E0, 0x2A5C4D1),
    ("get LockId::track bypass call", 0x29BB680, 0x29BB6FA),
    ("get LockId::track tracked call", 0x29BBE98, 0x29BBE9E),
    ("get payload: read lock, filtered collect, unlock", 0x2A4A560, 0x2A4A6F0),
    ("get payload: tracked-path collect", 0x2A4A997, 0x2A4A9CF),
    ("filtered collect (whole FDE)", 0x235D840, None),
    ("filter and clone next (whole FDE)", 0x294EF80, None),
    ("wall clock (whole FDE)", 0x1629690, None),
    ("Timespec::now clock_gettime call", 0x5C842E0, 0x5C842ED),
]


def window_end(img, first, last):
    lo, hi = img.fde(first)
    if last is None:
        return hi
    for ins in verify._MD.disasm(img.read(lo, hi - lo), lo):
        if ins.address == last:
            return last + ins.size
    raise SystemExit("%#x is not an instruction of FDE %#x" % (last, lo))


def main():
    data = verify.TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != verify.SHA256:
        raise SystemExit("unexpected target digest")
    img = verify.Image(data)
    version = subprocess.run(["llvm-objdump", "--version"], check=True, capture_output=True,
                             text=True).stdout.splitlines()
    lines = ["# target sha256 %s" % verify.SHA256,
             "# tool: %s" % " ".join(v.strip() for v in version[:2] if v.strip()),
             "# command: llvm-objdump -d -M intel --start-address=S --stop-address=E <target>"]
    for title, first, last in WINDOWS:
        if first not in verify.decode_fde(img, img.fde(first)[0])[1]:
            raise SystemExit("%#x is not an instruction boundary" % first)
        end = window_end(img, first, last)
        out = subprocess.run(["llvm-objdump", "-d", "-M", "intel", "--start-address=%#x" % first,
                              "--stop-address=%#x" % end, str(verify.TARGET)],
                             check=True, capture_output=True, text=True).stdout.splitlines()
        lines += ["", "## %s [%#x, %#x)" % (title, first, end)]
        lines += [line for line in out if line[:1] == " " and ":" in line]
    (HERE / "disassembly.llvm.txt").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
