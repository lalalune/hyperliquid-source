"""Observe the result slot and live prefix on every #115 greeting allocation refusal."""
import hashlib
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-005-i3907-greeting-encode-emulation"
G = runpy.run_path(str(SOURCE / "verify.py"))
OUT = HERE / "greeting.tsv"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def observe(h, copy, case, fields):
    _, number, kind, mode, _, wire, _, _, length, output, decode, calls = fields
    raw = bytes.fromhex(wire)
    rotation = None
    if kind.startswith("rotated("):
        rotation = tuple(None if v == "-" else int(v) for v in kind[8:-1].split(","))
    expected = raw if output == "=input" else bytes.fromhex(output)
    check(len(expected) == int(length), "complete row length")
    events = calls.split(";")
    sizes = []
    for pos, event in enumerate(events, 1):
        prev = sizes[-1] if sizes else 0
        pattern = rf"realloc\({prev}->(\d+)\)" if prev else r"malloc\((\d+)\)"
        match = re.fullmatch(pattern, event)
        check(match, f"unexpected growth {event}")
        size = int(match[1])
        sizes.append(size)
        status, _, _, _, dec, seen = h.run(copy, raw, mode, pos, rotation)
        check(status == "noreturn:handle_error" and dec == decode, "refusal path")
        check(seen.split(";") == [*events[:pos], f"handle_error(1,{size})"], "growth trace")
        mem = h.m.memory
        check(mem.bytes_at(G["RES"], 32) == b"\x5a" * 32, "the result slot was written")
        if mode == "grow":
            cap, ptr, used = struct.unpack("<QQQ", mem.bytes_at(G["ENC"] + 16, 24))
            check(cap == prev and used <= cap, "committed bounds")
            check(h.sizes.get(ptr) == cap if cap else ptr == 1, "live allocation")
            prefix = mem.bytes_at(ptr, used) if used else b""
            check(prefix == expected[:used], f"prefix {copy} {case} {pos}")
        else:
            check(mode == "two-pass" and len(events) == 1 and size == len(expected), "exact buffer")
            cap = used = 0
        yield "\t".join(map(str, (case, number, kind, mode, pos, "refused", cap, used,
                                   ",".join(map(str, sizes)))))


def replay():
    check(not G["DISCOVER"], "use fixed harness bindings")
    image = G["X"].load_image()
    G["check_bindings"](image)
    expected_digest = "e1a6910944723be9676ddf9dd2daccfa47661f7c59b5367eb7c9111d533bc627"
    check(hashlib.sha256(G["OUT"].read_bytes()).hexdigest() == expected_digest, "source vectors")
    lines = G["OUT"].read_text().splitlines()
    check(lines[0] == G["HEADER"], "header")
    rows = [line.split("\t") for line in lines[1:]]
    copies = []
    for name in G["COPIES"]:
        h = G["Harness"](image)
        complete = [r for r in rows if r[0] == name and r[6] == "ok"]
        check(len(complete) == 82, "complete cases")
        recovered = [line for i, row in enumerate(complete) for line in observe(h, name, i, row)]
        check(len(recovered) == 272, "number of allocation sites")
        print(name, len(recovered), "refusals, all result slots untouched", flush=True)
        copies.append(recovered)
        # The two min-capacity immediates were independently identified in the
        # greeting packet. A request for four bytes must fail the trace check.
        site = {"enc_a": 0x231E093, "enc_b": 0x5963A53}[name]
        altered = G["Harness"](image, {site: 4})
        check(complete[1][1:4] == ["0", "unit", "grow"], "control case")
        try:
            list(observe(altered, name, 1, complete[1]))
        except ValueError as mismatch:
            check(str(mismatch) == "growth trace", "unrelated control failure")
            print(f"{name} minimum 8 -> 4 at {site:#x} rejected")
        else:
            raise ValueError("accepted the wrong minimum growth")
    check(len(copies) == 2 and copies[0] == copies[1], "the two copies disagree")
    return "\n".join(["index\tcase\tkind\tmode\trefuse\toutcome\tcap\tprefix_len\trequests",
                      *copies[0], ""])


if __name__ == "__main__":
    observed = replay()
    if sys.argv[1:] == ["--write"]:
        OUT.write_text(observed)
    check(OUT.read_text() == observed, "greeting.tsv differs from #115")
    print(G["X"].SHA256, "greeting.tsv verified")
