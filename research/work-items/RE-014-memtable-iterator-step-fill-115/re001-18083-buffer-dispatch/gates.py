"""RE-001 #18083. Compare StepFill with static #115 paths and supplied virtual returns."""
import hashlib
import itertools
import runpy
import sys
from pathlib import Path

import capstone

from events import BASE, CURRENT, NAMES
from routes import BUFFER, OTHER, SHA, check, load, trace

MODEL = Path("tools/memtable_iterator_step_fill_115.py")
CALLS = {**NAMES, 0x5f08940: "dispatch_slot", 0x5f08a13: "predicate",
         0x5f089b0: "free_old_detail"}
# Width and status operands used to supply branch conditions below.
FIELDS = {
    0x5f08802: "mov r13, qword ptr [rbx + 0x60]",
    0x5f08829: "cmp byte ptr [rbx + 0x58], 0",
    0x5f08833: "cmp byte ptr [rbx + 0x68], 0",
    0x5f08942: "jmp 0x5f08812",
    0x5f08954: "jne 0x5f088b7",
    0x5f08a21: "jmp 0x5f0895a",
    0x5f08950: "cmp byte ptr [rbx + 0x68], 0",
    0x5f0897b: "movzx eax, word ptr [rsp]",
    0x5f08986: "mov dword ptr [rbx + 0x68], edx",
    0x5f08989: "movzx edx, word ptr [rsp + 4]",
    0x5f0898e: "mov word ptr [rbx + 0x6c], dx",
    0x5f089c4: "movzx eax, byte ptr [rbx + 0x68]",
    0x5f089c8: "test al, al",
}


def check_fields(code):
    for addr, text in FIELDS.items():
        ins = code[addr]
        assert ins.mnemonic + " " + ins.op_str == text, hex(addr)


def compare(code, model):
    mismatch = [0, 0, 0]
    counts = {}
    bits = (False, True)
    words = (0, 2, 0x100, 0x102)
    for row in itertools.product(*([bits] * 8), words, words):
        inline, wide, valid, known, first, last, default, old, initial, reply = row
        # Conditional static paths from the slot comparison. No perf helper,
        # short prefix, normal returns, no mutation of the outer receiver.
        # For the known predicate, +0x68 is re-read after a wide inline
        # step only when the reader has installed its result. Otherwise the
        # shared check sees the original status. An override skips both tests.
        shared = reply if inline and wide else initial
        taken = {
            0x5f087c0: not inline, 0x5f087ce: True, 0x5f087e8: False,
            0x5f0880c: wide, 0x5f088a9: not known, 0x5f088b1: valid,
            0x5f08954: bool(initial & 255), 0x5f08a17: not first,
            0x5f089ae: not old, 0x5f089bd: True, 0x5f089ca: not (reply & 255),
            0x5f08823: not known, 0x5f0882d: not valid,
            0x5f08837: bool(shared & 255), 0x5f0890f: not last,
            0x5f08844: not default, 0x5f0891f: default, 0x5f08863: True,
        }
        sites = trace(code, 0x5f087b2, taken)
        expected = [CALLS[a] for a in sites if CALLS[a]]
        pair = (1, 5, 256) if BUFFER in sites else (17, 3, 256) if OTHER in sites else None
        decisions = iter((first, last) if inline and wide else (last, last))
        m = model(known_step=inline, width=8 if wide else 0, predicate_known=known,
                  initial_valid=valid, initial_status=(initial, 0, "old" if old else None),
                  inner_advance=lambda: None, inner_valid=lambda: valid, dispatch_slot=lambda: None,
                  predicate=lambda: next(decisions), reader=lambda: (reply, 0x10002, "new"),
                  report=lambda: None, provider_default=default,
                  default_buffer=lambda: b"\x05hello", provider=lambda: (17, 3))
        result = m.run()
        mismatch[0] += result != (pair is not None, pair)
        mismatch[1] += m.events != expected
        mismatch[2] += m.reported != (["new"] if "report" in expected else [])
        counts[tuple(sites)] = counts.get(tuple(sites), 0) + 1
    return counts, mismatch


if __name__ == "__main__":
    code = load()
    check(code)
    check_fields(code)
    print("node115", SHA)
    for addr, text in FIELDS.items():
        ins = code[addr]
        print(hex(addr), ins.bytes.hex(), text)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for addr, index in ((0x5f08942, 1), (0x5f08954, 1), (0x5f08a21, 1)):
        altered = bytearray(code[addr].bytes)
        altered[index] ^= 1
        ins, = decoder.disasm(bytes(altered), addr)
        try:
            check_fields({**code, addr: ins})
        except AssertionError:
            print("rejected", hex(addr), altered.hex(), ins.mnemonic, ins.op_str)
        else:
            raise AssertionError(hex(addr))
    for path in sys.argv[1:] or [MODEL]:
        digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
        assert digest in (BASE, CURRENT)
        counts, mismatch = compare(code, runpy.run_path(str(path))["StepFill"])
        for sites, number in sorted(counts.items()):
            print(number, *map(hex, sites))
        print("model", digest, "cases", sum(counts.values()), "paths", len(counts))
        print("return, event and report mismatches", *mismatch)
        assert sum(counts.values()) == 4096
        if digest == BASE:
            assert mismatch == [656, 1656, 512]
        else:
            assert mismatch == [0, 0, 0]
