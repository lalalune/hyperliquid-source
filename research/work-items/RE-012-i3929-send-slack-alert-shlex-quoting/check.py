#!/usr/bin/env python3
"""Check the node #115 bytes behind the send-slack-alert shlex-quoting README. Static: the target is only read."""
import hashlib
import json
import pathlib
import re
import sys

import capstone

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_SHARD = ROOT / "research/byte-windows/dep-vendored-crates-05.json"
WINDOW_ID = "node115-vendored-crates-storage-restore-copy-5c67050"

# The unquoted set of shlex 1.3.0 `unquoted_ok` (bytes.rs), as the u128 mask `unquoted_ok_fast` shifts.
UNQUOTED = b"+-./:@]_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
MASK = sum(1 << c for c in UNQUOTED)

CODE = {
    # Move 0x1502da0 renders its three words with 0x15b0450.
    0x1502E49: ("call", "0x15b0450", "renderer"),
    # Renderer 0x15b0450: collector, then one-space join.
    0x15B04A0: ("call", "0x1541040", "collector"),
    0x15B0546: ("call", "0x150d100", "join"),
    # Collector 0x1541040: blank test, then the quoter, for the first and later words.
    0x15410C2: ("call", "0x150caf0", "first word trim"),
    0x15410CA: ("je", "0x15410a0", "skip a blank first word"),
    0x15410DD: ("call", "qword ptr [0x64e0a60]", "quote first word"),
    0x1541195: ("call", "0x150caf0", "later word trim"),
    0x154119D: ("je", "0x1541170", "skip a blank later word"),
    0x15411B0: ("call", "qword ptr [0x64e0a60]", "quote later word"),
    # Quoter 0x5c67050: shlex 1.3.0 Quoter::quote.
    0x5C670B5: ("mov", "byte ptr [rax + r14], 0x27", "empty word gives ''"),
    0x5C670D8: ("cmp", "byte ptr [r15], 0x5e", "leading ^ only single-quoted"),
    0x5C67122: ("movabs", f"r8, {MASK >> 64:#x}", "unquoted mask, bytes 64..127"),
    0x5C6712F: ("movabs", f"r8, {MASK & (2**64 - 1):#x}", "unquoted mask, bytes 0..63"),
    0x5C67237: ("mov", "byte ptr [rax + r14], 0x27", "single-quote chunk"),
    0x5C672FB: ("mov", "byte ptr [rax + r14], 0x22", "double-quote chunk"),
    0x5C6735D: ("mov", "byte ptr [rax + r14], 0x5c", "backslash escape"),
    0x5C6739F: ("mov", "byte ptr [rax + r13 + 1], 0x22", "closing double quote"),
}

DATA = {0x468CCA: b" "}  # join separator
SLOTS = {0x64E0A60: 0x5C67050}  # quoter


def resolve(insn) -> str:
    end = insn.address + insn.size
    return re.sub(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]",
                  lambda m: f"[{end + (1 if m[1] == '+' else -1) * int(m[2], 0):#x}]", insn.op_str)


def check(data, at, slots) -> list[str]:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bad = []
    for address, (mnemonic, operands, what) in CODE.items():
        o = at(address)
        insn = next(md.disasm(bytes(data[o : o + 16]), address), None)
        if ((insn.mnemonic, resolve(insn)) if insn else None) != (mnemonic, operands):
            bad.append(f"{address:#x} {what}")
    for address, want in DATA.items():
        o = at(address)
        if bytes(data[o : o + len(want)]) != want:
            bad.append(f"data {address:#x}")
    for slot, target in SLOTS.items():
        if slots.get(slot) != target:
            bad.append(f"slot {slot:#x} is not {target:#x}")
    return bad


def main() -> int:
    image = x86_115.load_image()
    data = image.blob
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    at = image.offset
    slots = image.relative()
    if bad := check(data, at, slots):
        sys.exit("\n".join(bad))
    for start, end in [(0x15B0450, 0x15B0625), (0x1541040, 0x154130A), (0x5C67050, 0x5C67554)]:
        fde = image.exact_fde(start)
        if not fde or (fde[0], fde[1]) != (start, end):
            sys.exit(f"FDE {start:#x}..{end:#x}: {fde}")
    shard = json.loads(WINDOW_SHARD.read_text())
    windows = shard["windows"] if isinstance(shard, dict) else shard
    (window,) = [w for w in windows if w["id"] == WINDOW_ID]
    body = bytes(data[at(window["start"]) : at(window["end"])])
    if (window["start"], window["end"]) != (0x5C67050, 0x5C67554) or \
            hashlib.sha256(body).hexdigest() != window["target_body_sha256"] or \
            window["source_kind"] != "published-crate rebuild" or "shlex 1.3.0" not in window["label"]:
        sys.exit(f"byte window {WINDOW_ID} does not cover the quoter")
    print(f"{len(CODE)} instruction anchors, {len(DATA)} data record and {len(SLOTS)} slot match; "
          f"3 exact FDEs; byte window {WINDOW_ID} covers the quoter ({len(body)} bytes)")
    # Controls: every changed byte and every moved slot must be reported exactly once.
    offsets = [at(address) + 1 for address in CODE]
    offsets += [at(address) + len(want) - 1 for address, want in DATA.items()]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at, slots)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    # The two mask immediates: one bit flipped inside each must be caught.
    for address in (0x5C67122, 0x5C6712F):
        changed[at(address) + 2] ^= 0x10
        if len(check(changed, at, slots)) != 1:
            sys.exit(f"a changed mask bit at {address:#x} was not reported once")
        changed[at(address) + 2] ^= 0x10
    for slot in SLOTS:
        moved = dict(slots)
        moved[slot] += 1
        if len(check(data, at, moved)) != 1:
            sys.exit(f"a moved slot {slot:#x} was not reported once")
    print(f"controls: {len(offsets)} one-bit changes, 2 mask-bit changes and {len(SLOTS)} moved slot each reported once")
    return 0


if __name__ == "__main__":
    sys.exit(main())
