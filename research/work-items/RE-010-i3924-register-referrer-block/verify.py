#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Interpret #115 registerReferrer wrappers through the shared writer on synthetic maps."""
import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-004-i3913-register-referrer-emulation"
g = runpy.run_path(str(BASE / "verify.py"))
x, raw, require = g["x"], g["raw"], g["require"]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SLOT = 0x64E6A38
# direct call VA, wrapper, tracker offset, relative jump table (where checked)
COPIES = [(0x2BDC1E1, 0x285C730, 0x7D8, 0x60A360),
          (0x55FA0DD, 0x5342CD0, 0x7D8, 0x927B08),
          (0x55FB1AD, 0x5342D80, 0x1348, None)]


def check_calls(image):
    def relative(at):
        return at + 4 + int.from_bytes(raw(image, at, 4), "little", signed=True)

    require(raw(image, 0x79DD60 + 15, 1) == b"\x03", "known user class")
    require(image.relative()[SLOT] == g["START"] == 0x3C193D0, "writer relocation")
    g["static_facts"](image)
    for call, start, delta, table in COPIES:
        if table:
            offset = int.from_bytes(raw(image, table + 15 * 4, 4), "little", signed=True)
            require(table + offset == call - 35, "index 15 arm")
        require(raw(image, call, 1) == b"\xe8" and relative(call + 1) == start, "wrapper caller")
        require(image.exact_fde(start) == (start, start + 173), "wrapper FDE")
        require(raw(image, start + 36, 4) == delta.to_bytes(4, "little"), "tracker offset")
        require(raw(image, start + 65, 2) == b"\xff\x15" and relative(start + 67) == SLOT, "writer call")
        print(f"call {call:#x} -> {start:#x}..{start+173:#x} tracker +{delta:#x} -> [{SLOT:#x}] -> {g['START']:#x}")
    # Static link from perpetual fill settlement to the fee-row writer.
    for start, end in [(0x2419810, 0x241A3C0), (0x44896F0, 0x448A362), (0x3C1A3F0, 0x3C1A50B)]:
        require(image.exact_fde(start) == (start, end), "credit path FDE")
    require(raw(image, 0x2419EE5, 2) == b"\xff\x15" and relative(0x2419EE7) == 0x64E5B40
            and image.relative()[0x64E5B40] == 0x44896F0, "side writer")
    require(raw(image, 0x4489B30, 10) == bytes.fromhex("498b5f304883fb020f84")
            and relative(0x4489B3A) == 0x4489DBD, "tag 2 bypass")
    require(raw(image, 0x4489B71, 1) == b"\xe8" and relative(0x4489B72) == 0x3C1A3F0, "credit")
    for va, n in [(0x2419EE5, 6), (0x4489B30, 14), (0x4489B71, 5)]:
        print(f"fee path {va:#x} {raw(image, va, n).hex()}")


def interpret(image, copy, case, patches=None):
    _, start, delta, _ = copy
    run = g["Run"](image, case, patches)
    m, mem = run.m, run.mem
    mem.statics[SLOT] = image.relative()[SLOT]
    m.real = m.real | {g["START"]}
    head, out = g["H"] + 0x1800, g["OUT"]
    mem.put_bytes(out, bytes(128))
    for i, word in enumerate([len(run.code), g["CODE_AT"], len(run.code)]):
        mem.write(head + i * 8, 8, word)
    run.frozen[head] = mem.bytes_at(head, 24)
    args = {x.RDI: out, x.RSI: head, x.RDX: g["USER_AT"], x.RCX: g["TRACKER"] - delta}
    require(m.run(start, args) == out, "response pointer")
    for at, data in run.frozen.items():
        require(mem.bytes_at(at, len(data)) == data, "input preserved")
    tag = mem.read(out, 1)
    require(tag in (14, 15), "response variant")
    error = mem.read(out + 16, 2) if tag == 15 else 0
    if error == 0x158:
        require(mem.read(out + 24, 8) == head, "overlong payload")
    entered = g["START"] in m.seen
    require(entered == ("user" in run.trace), "writer entry and user lookup")
    # Extract changes from interpreted memory. Require every prior row and
    # every opaque history header to survive, including across tree inserts.
    refs = {u: (s.encode(), r, b, q) for u, s, r, b, q in case["refs"]}
    codes = {s.encode(): u for s, u in case["codes"]}
    added_refs, added_codes, owned = [], [], set()
    users = sorted(refs)
    for user, ptr in run.ref_records():
        code, header = run.read_string(ptr)
        if header[2]:
            owned.add(header[1])
        history, quota = run.words(ptr + 24, 4), run.words(ptr + 56, 3)
        if user in refs:
            salt = 0x700 + users.index(user)
            require((code, *quota) == refs.pop(user) and history == (salt, 4, 16 + salt, 3 * salt), "old record")
        else:
            require(history == (0, 4, 0, 0), "new history")
            added_refs.append("/".join([user.hex(), g["h"](code), *map(str, quota)]))
    for code, header, owner, _ in run.code_entries():
        if header[2]:
            owned.add(header[1])
        if code in codes:
            require(owner == codes.pop(code), "old code")
        else:
            added_codes.append(g["h"](code) + "/" + owner.hex())
    require(not refs and not codes and set(run.live) == owned, "old keys and owned buffers")
    require(len(added_refs) == len(added_codes) == int(tag == 14), "insert count")
    return (tag, f"{error:x}", int(entered), *[rows[0] if rows else "-" for rows in (added_refs, added_codes)])


def main(write):
    image = x.load_image(x.BINARY, SHA)
    print("RE-010 #3924 registerReferrer #115", SHA)
    check_calls(image)
    vectors = (BASE / "vectors.tsv").read_bytes()
    require(sha256(vectors).hexdigest() == "80dec0adca5c1a7d1a7c7b901122e01fd9e2689391f45a4e96bdf44ccf2210bf",
            "RE-004 input rows used by Rust")
    sources = [line.split("\t") for line in vectors.decode().splitlines() if line.startswith("case\t")]
    lines = ["# zero-based RE-004 case\ttag\terror(hex or 0)\tuser lookup\tadded referrer\tadded code"]
    observations = {}
    for i, (case, fields) in enumerate(zip(g["CASES"], sources, strict=True)):
        if case["mode"]:
            continue
        require(fields[1:5] == [case["label"], "0", case["user"].hex(), g["h"](case["code"].encode())], "fixture")
        results = [interpret(image, copy, case) for copy in COPIES]
        require(results[0] == results[1] == results[2], case["label"])
        observations[i] = results[0]
        lines.append("\t".join(map(str, [i, *results[0]])))
    print("cases", len(observations), "x", len(COPIES), "copies, per-copy (tag,error,lookup)",
          dict(sorted(Counter(row[:3] for row in observations.values()).items())))
    for i, va, expected, change in [(14, 0x285C730 + 18, 0x65, 0x64), (0, 0x285C730 + 47, 0, 1),
                                    (2, 0x3C1961D, 0x40, 0x41), (10, 0x3C195D9, 0x72, 0x73),
                                    (20, 0x3C19672, 0x74, 0x75), (21, 0x3C196FA, 0x75, 0x74)]:
        require(raw(image, va, 1)[0] == expected, "control input")
        try:
            result = interpret(image, COPIES[0], g["CASES"][i], {va: change})
        except ValueError as error:
            result = str(error)
        require(result != observations[i], "undetected control")
        print(f"case {i} overlay {va:#x} {expected:02x}->{change:02x} detected", str(result)[:120])
    path = HERE / "results.tsv"
    text = "\n".join(lines) + "\n"
    if write:
        path.write_text(text)
    require(path.read_text() == text, "different target results")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
