#!/usr/bin/env python3
"""Check the node #115 bytes behind the README: which fields of the state the
begin step and the admission of a signed action read and write, and the gate of
`evmUserModify`. Then check that the table of uses in the README is the one of
`src/hl-node/src/state_start.rs`.

Static: the target is only read; it is never executed. Every anchor must match,
and one meaningful byte of each is flipped once: each flip must break exactly
one anchor.
"""
import hashlib
import pathlib
import re
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CALLS = {
    0x5A04FE9: (0x5483850, "apply body: the begin step, before the actions"),
    0x5484ECA: (0x582C250, "admission: the ust row of the account, made if it has none"),
    0x2C1D5B1: (0x2A8AB70, "evmUserModify: first the check of the account"),
    0x2C1D8D1: (0x2DB5DA0, "evmUserModify: the entry of the account ..."),
    0x2C1D8D9: (0x2424400, "... made if it has none"),
}
CODE = {
    # begin step 0x5483850 (r13 = context, r9 = block time, rcx = round)
    0x5483867: ("4c8b2e", "r13 = [rsi], the context"),
    0x548386F: ("4d8d6560", "the time is at +0x60"),
    0x548388C: ("413b4560", "the new date against the old one ..."),
    0x5483899: ("413b5564", "... then the second ..."),
    0x54838A6: ("413b5568", "... then the nanoseconds ..."),
    0x54838AA: ("7706", "... a later time goes on to the store ..."),
    0x54838AC: ("eb25", "... an equal or earlier one passes it"),
    0x54838B7: ("41895574", "the previous time +0x74 ..."),
    0x54838BF: ("4989556c", "... and +0x6c takes the old time"),
    0x54838C6: ("49891424", "the time +0x60 ..."),
    0x54838CE: ("4189542408", "... and +0x68 takes that of the block"),
    0x54838D3: ("498b7528", "the height +0x28 ..."),
    0x54838D7: ("48ffc6", "... plus one"),
    0x54838E5: ("49895528", "... stored"),
    0x54838F1: ("49894d30", "the round +0x30 is the argument"),
    # admission 0x54848e0 (r14 = Locus, r12 = signed action)
    0x5484B7D: ("498b86400b0000", "the attempts, +0xb40 ..."),
    0x5484B84: ("48ffc0", "... plus one ..."),
    0x5484B92: ("498986400b0000", "... stored before the nonce is looked at"),
    0x5484B99: ("498dbef03a0000", "the nonce sets, +0x3af0"),
    0x5484BEB: ("3da2010000", "only if the nonce is good ..."),
    0x5484BFD: ("498b86480b0000", "... the admitted actions, +0xb48 ..."),
    0x5484C04: ("48ffc0", "... plus one ..."),
    0x5484C0F: ("498986480b0000", "... stored"),
    0x5484ECF: ("48036808", "row +8: the weight is added ..."),
    0x5484EE2: ("48894808", "... and stored"),
    0x5484EE6: ("498d5660", "the time of the block ..."),
    0x5484EF0: ("895038", "... goes to row +0x38 ..."),
    0x5484EF3: ("48894830", "... and +0x30"),
    # the last check of the startup 0x595aff0 (rbx = version of the state, rax = that of the release)
    0x595B108: ("4839c3", "the two hardfork versions are compared ..."),
    0x595B10B: ("7505", "... and any other version is an error"),
    # evmUserModify 0x2c1d590 (rbx = Exchange, ebp = the choice)
    0x2C1D5A1: ("89cd", "the choice"),
    0x2C1D5A6: ("4889f3", "rbx = Exchange"),
    0x2C1D8A1: ("80bbad42000000", "evm_enabled, +0x42ad ..."),
    0x2C1D8A8: ("0f844b010000", "... if off ..."),
    0x2C1D9F9: ("6641c746109200", "... 0x92"),
    0x2C1D8B3: ("4080fd02", "no choice (2) changes nothing"),
    0x2C1D8BD: ("4881c6f83f0000", "user_to_evm_state, +0x3ff8"),
    0x2C1D8DE: ("4088681c", "row +0x1c takes the choice"),
}


def check(data, at):
    bad = []
    for address, (target, what) in CALLS.items():
        o = at(address)
        if data[o] != 0xE8 or address + 5 + struct.unpack_from("<i", data, o + 1)[0] != target:
            bad.append("%#x %s" % (address, what))
    for address, (want, what) in CODE.items():
        want = bytes.fromhex(want)
        if bytes(data[at(address):][:len(want)]) != want:
            bad.append("%#x %s" % (address, what))
    return bad


def uses_of_source():
    """(state, index) -> use, from the two `match` blocks of `uses`."""
    text = (ROOT / "src/hl-node/src/state_start.rs").read_text()
    text = text[text.index("pub fn uses()"):]
    out = {}
    for state, last in (("exchange", 58), ("locus", 15)):
        block = text[text.index("let %s = |" % state):]
        block = block[:block.index("_ => Use::Kept")]
        for row in re.findall(r"([\d |]+) => Use::(\w+)", block):
            for index in row[0].split("|"):
                if (state, int(index)) in out:
                    raise SystemExit("duplicate use of %s %s in state_start.rs" % (state, index))
                out[state, int(index)] = row[1]
        assert all(index <= last for (s, index) in out if s == state)
    return out


def uses_of_readme():
    rows = re.findall(r"^\| (exchange|locus) (\d+) \| `\w+` \| (Advanced|Read) \|", (HERE / "README.md").read_text(), re.M)
    out = {}
    for state, index, use in rows:
        if (state, int(index)) in out:
            raise SystemExit("duplicate use of %s %s in README.md" % (state, index))
        out[state, int(index)] = use
    return out


def main():
    image = x86_115.load_image()
    data = image.blob
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    at = image.offset
    if bad := check(data, at):
        sys.exit("\n".join(bad))
    offsets = [at(a) + 4 for a in CALLS] + [at(a) + len(w) // 2 - 1 for a, (w, _) in CODE.items()]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at)) != 1:
            sys.exit("a flip at %#x is not caught exactly once" % offset)
        changed[offset] ^= 1
    print("anchors %d match; %d flips each caught once" % (len(CALLS) + len(CODE), len(offsets)))
    source, readme = uses_of_source(), uses_of_readme()
    if source != readme:
        sys.exit("the README and state_start.rs differ: %s" % sorted(set(source.items()) ^ set(readme.items())))
    print("uses: %d fields advanced, %d read, %d kept" % (
        sum(u == "Advanced" for u in source.values()), sum(u == "Read" for u in source.values()), 58 + 16 - len(source)))


if __name__ == "__main__":
    main()
