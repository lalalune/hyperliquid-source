#!/usr/bin/env python3
"""Export the raw llvm-objdump windows cited by this packet (independent of Capstone and the interpreter).

    python3 research/work-items/RE-012-node115-vault-summaries-cache-writers/export_disassembly.py

Window ends come from the FDE-bounded Capstone decode in verify.py, so every window starts and ends on an
instruction boundary inside one FDE.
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
    ("cache constructor (whole FDE)", 0x2504AF0, None),
    ("init future 1: self-pointer spill at entry", 0x2AEAF3D, 0x2AEAF5C),
    ("init future 1: user-role cache, boxed compute future, poll, constructor call", 0x2AED829, 0x2AED998),
    ("init future 1: resume dispatch into the poll", 0x2AEE47C, 0x2AEE4FA),
    ("init future 1: X, ArcInner image, allocation and strong increment", 0x2AEDBDC, 0x2AEDCB0),
    ("init future 1: landing-pad drop of the ArcInner image", 0x2AEF351, 0x2AEF359),
    ("init future 2: self-pointer spill at entry", 0x2CB654D, 0x2CB656C),
    ("init future 2: user-role cache, boxed compute future, poll, constructor call", 0x2CB8E49, 0x2CB8FB8),
    ("init future 2: resume dispatch into the poll", 0x2CB99B1, 0x2CB9A4C),
    ("init future 2: X, ArcInner image, allocation and strong increment", 0x2CB91C6, 0x2CB929A),
    ("init future 2: landing-pad drop of the ArcInner image", 0x2CBA915, 0x2CBA91D),
    ("ArcInner drop 1 (whole FDE)", 0x2A966C0, None),
    ("ArcInner drop 2 (whole FDE)", 0x2C84910, None),
    ("handler: O = [[future + 8] + 8] and C = O + 0x708", 0x29695C6, 0x29695CE),
    ("inner compute poll (whole FDE)", 0x2979C10, None),
    ("compute LockId::track bypass call", 0x29B1D99, 0x29B1D99),
    ("compute LockId::track tracked call", 0x29B25A2, 0x29B25A2),
    ("handler: update stage call", 0x2969610, 0x2969610),
    ("update LockId::track bypass jump", 0x29D5B6C, 0x29D5B6C),
    ("update LockId::track tracked call", 0x29D62D3, 0x29D62D3),
    ("update payload (whole FDE)", 0x2A5C2E0, None),
    ("cache drop glue 1 (whole FDE)", 0x2A9D3C0, None),
    ("cache drop glue 2 (whole FDE)", 0x2C8A8E0, None),
    ("other +0x6a8 writer entry: 0x2a5c7e0", 0x2A5C7E0, 0x2A5C828),
    ("other +0x6a8 writer entry: 0x2a5cc50", 0x2A5CC50, 0x2A5CC9E),
    ("other +0x6a8 writer entry: 0x2a5d0f0", 0x2A5D0F0, 0x2A5D165),
    ("other +0x6a8 writer entry: 0x2a5d6a0", 0x2A5D6A0, 0x2A5D73B),
    ("other +0x6a8 writer entry: 0x4fca1c0", 0x4FCA1C0, 0x4FCA219),
    ("other +0x6a8 writer entry: 0x4fca680", 0x4FCA680, 0x4FCA71B),
    ("other +0x6a8 writer entry: 0x4fcac10", 0x4FCAC10, 0x4FCAC88),
    ("other +0x6a8 writer entry: 0x4fcb120", 0x4FCB120, 0x4FCB168),
    ("other +0x6a8 writer entry: 0x4fcb590", 0x4FCB590, 0x4FCB5EB),
    ("other +0x6a8 writer entry: 0x4fcbe60", 0x4FCBE60, 0x4FCBEC4),
    ("other +0x6a8 writer entry: 0x4fcc3a0", 0x4FCC3A0, 0x4FCC3E8),
    ("other +0x6a8 writer entry: 0x4fcc810", 0x4FCC810, 0x4FCC887),
    ("other +0x6a8 writer entry: 0x4fccd50", 0x4FCCD50, 0x4FCCDA2),
    ("summary collector: Clearinghouses::get(0) guard and builder context, first entry", 0x2383020, 0x238308C),
    ("summary collector: later entries", 0x23833A4, 0x2383409),
    ("summary collector: unwrap failure", 0x23834E8, 0x2383514),
    ("Clearinghouses::get (whole FDE)", 0x446B2F0, None),
    ("Clearinghouses::get_mut (whole FDE)", 0x446B3F0, None),
    ("per-vault builder: context into vault_equity", 0x2ED78C0, 0x2ED7922),
    ("vault_equity entry", 0x44AAD40, 0x44AAD5E),
    ("vault amount (whole FDE)", 0x44A9430, None),
    ("checkpoint writer: cls, scl, blp, vlt fields", 0x5481A90, 0x5481C80),
    ("other cls key writer 0x5480950 (+0x7c0 layout)", 0x5480AE0, 0x5480B4E),
    ("other cls key writer 0x55e9430 (+0x7c0 layout)", 0x55E94E6, 0x55E9504),
    ("other cls key writer 0x55e98c0 (+0x1330 layout)", 0x55E9976, 0x55E9994),
    ("checkpoint field writer: blp key", 0x56747AD, 0x56747B4),
    ("checkpoint field writer: vlt key", 0x5673E1E, 0x5673E25),
    ("compute payload: vault table and count", 0x2A5813D, 0x2A58165),
    ("num_vaults payload: vault count", 0x2A3677D, 0x2A3677D),
    ("pointer census: Arc drop that loads the +0x6a8 qword as a pointer (whole FDE)", 0x5A8C9F0, None),
    ("pointer census: 0x5ce86d0 entry", 0x5CE86D0, 0x5CE86F1),
    ("pointer census: 0x5ce8da0 entry", 0x5CE8DA0, 0x5CE8DBC),
    ("pointer census: 0x15b9940 (whole FDE)", 0x15B9940, None),
    ("pointer census: 0x172f2b0 (whole FDE)", 0x172F2B0, None),
    ("pointer census: 0x5628d20 (whole FDE)", 0x5628D20, None),
    ("pointer census: add rdi, 0x6a8 into 0x5628d20", 0x5626347, 0x562634E),
    ("pointer census: add rdi, 0x6a8 into memmove (btree node)", 0x1CAF260, 0x1CAF273),
    ("pointer census: memcpy into +0x6a8 in constructor 0x2505040", 0x2505413, 0x250542E),
    ("pointer census: flag of constructor 0x2505040", 0x25054D5, 0x25054D5),
    ("plain +0x6a8 store in 0x15c5390", 0x15C6661, 0x15C6661),
    ("plain +0x6a8 store in 0x1737fc0", 0x17392A7, 0x17392A7),
    ("plain +0x6a8 store in 0x2ad7140", 0x2AD935A, 0x2AD936D),
    ("plain +0x6a8 store in 0x2ae7fd0", 0x2AE928E, 0x2AE928E),
    ("plain +0x6a8 store in 0x2b0cc50", 0x2B0E5A4, 0x2B0E5A4),
    ("plain +0x6a8..0x6aa stores in 0x2cad9b0", 0x2CB0737, 0x2CB0751),
    ("plain +0x6a8 store in 0x2cb37d0", 0x2CB4AA5, 0x2CB4AA5),
    ("plain +0x6a8 store in 0x5a64aa0", 0x5A68F08, 0x5A68F24),
    ("plain +0x6a8 store in 0x5a806f0", 0x5A80C79, 0x5A80C94),
]


def window_end(dec, first, last):
    rows = dec.rows(first)
    if first not in {r[0] for r in rows}:
        raise SystemExit("%#x is not an instruction boundary" % first)
    if last is None:
        return rows[-1][0] + rows[-1][1]
    for a, size, _, _ in rows:
        if a == last:
            return last + size
    raise SystemExit("%#x is not an instruction of the FDE of %#x" % (last, first))


def main():
    data = verify.TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != verify.SHA256:
        raise SystemExit("unexpected target digest")
    dec = verify.Decoder(verify.Image(bytearray(data)))
    version = subprocess.run(["llvm-objdump", "--version"], check=True, capture_output=True,
                             text=True).stdout.splitlines()
    lines = ["# target sha256 %s" % verify.SHA256,
             "# tool: %s" % " ".join(v.strip() for v in version[:2] if v.strip()),
             "# command: llvm-objdump -d -M intel --start-address=S --stop-address=E <target>"]
    for title, first, last in WINDOWS:
        end = window_end(dec, first, last)
        out = subprocess.run(["llvm-objdump", "-d", "-M", "intel", "--start-address=%#x" % first,
                              "--stop-address=%#x" % end, str(verify.TARGET)],
                             check=True, capture_output=True, text=True).stdout.splitlines()
        lines += ["", "## %s [%#x, %#x)" % (title, first, end)]
        lines += [line for line in out if line[:1] == " " and ":" in line]
    (HERE / "disassembly.llvm.txt").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
