#!/usr/bin/env python3
"""Check the node #115 bytes behind the state-file framing reader. Static: the target is only read.

1. All five Locus name matchers: exact FDE extents, the 16 names in order, the
   index each match returns and 16 for every other key (so `aux` is ignored).
2. The record-length texts of AbciStateDe, Exchange and Locus.
3. The Rust reader tables equal these names and the Exchange matcher names of
   RE-010-node115-exchange-field-visitors.
Mutation controls perturb one name byte, one returned index, the default and a
length text, and each must be caught.
"""
import hashlib
import pathlib
import re
import sys

import capstone

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOCUS = ["ctx", "cls", "scl", "ftr", "ust", "chn", "pdl", "uaR", "blp", "qus", "ctr", "uac", "vlt", "hcm", "pmu", "msc"]
MATCHERS = {0x2A6D570: 0x2A6D79E, 0x2A6D7A0: 0x2A6D9CE, 0x3BD38A0: 0x3BD3ACE, 0x3BD3AD0: 0x3BD3CFE, 0x5472FD0: 0x54731FE}
TEXTS = {
    b"struct AbciStateDe with 1 element": 5,
    b"struct Exchange with 59 elements": 1,
    b"struct Locus with 16 elements": 5,
}
READER = ROOT / "src/node115-abci/src/state/state_file.rs"
VISITORS = ROOT / "research/work-items/RE-010-node115-exchange-field-visitors/harness/l/src/lib.rs"

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def matcher(code, start):
    """Names compared, in order, and the index each outcome stores at [rax+1]."""
    ins = list(MD.disasm(code, start))
    by_va = {i.address: i for i in ins}
    names, results, word = [], [], None
    for k, i in enumerate(ins):
        if i.mnemonic == "xor" and i.op_str.startswith("ecx, 0x"):
            word = int(i.op_str.split(", ")[1], 16)
        elif i.mnemonic == "xor" and i.op_str.startswith("edx, 0x") and word is not None:
            names.append((word.to_bytes(2, "little") + bytes([int(i.op_str.split(", ")[1], 16)])).decode())
            word = None
            nxt = ins[k + 2]  # or dx, cx ; je target  (or sete for the last)
            if nxt.mnemonic == "je":
                target = by_va[int(nxt.op_str, 16)]
                if target.mnemonic == "xor" and target.op_str == "ecx, ecx":
                    results.append(0)
                elif target.mnemonic == "mov" and target.op_str.startswith("cl, "):
                    results.append(int(target.op_str.split(", ")[1], 16))
                else:
                    results.append(None)
            elif nxt.mnemonic == "sete":
                # mov cl, 0x10 ; sub cl, dl: 15 on a match, 16 otherwise.
                tail = [x.mnemonic + " " + x.op_str for x in ins[k + 3:k + 6]]
                results.append(15 if tail[:2] == ["mov cl, 0x10", "sub cl, dl"] else None)
    head = [x.mnemonic + " " + x.op_str for x in ins[:4]]
    default = head[1] == "mov cl, 0x10" and head[2] == "cmp rdx, 3" and head[3].startswith("jne ")
    return names, results, default


def check(blob, image) -> list[str]:
    bad = []
    for start, end in MATCHERS.items():
        try:
            if image.exact_fde(start) != (start, end):
                bad.append(f"{start:#x} FDE extent")
                continue
        except x86_115.EvidenceError as error:
            bad.append(str(error))
            continue
        code = bytes(blob[image.offset(start):image.offset(end)])
        names, results, default = matcher(code, start)
        if names != LOCUS:
            bad.append(f"{start:#x} names {names}")
        if results != list(range(16)):
            bad.append(f"{start:#x} indices {results}")
        if not default:
            bad.append(f"{start:#x} default is not 16 for other lengths")
    for text, count in TEXTS.items():
        found = len(re.findall(re.escape(text), blob))
        if found != count:
            bad.append(f"{text.decode()!r} found {found} times, expected {count}")
    return bad


def reader_tables() -> list[str]:
    src = READER.read_text(encoding="utf-8")
    bad = []
    locus = re.search(r"LOCUS_FIELDS: \[&str; 16\] = \[(.*?)\];", src, re.S).group(1)
    if re.findall(r'"(\w+)"', locus) != LOCUS:
        bad.append("Rust LOCUS_FIELDS")
    exchange = re.findall(r'"(\w+)"', re.search(r"EXCHANGE_FIELDS: \[&str; 59\] = \[(.*?)\];", src, re.S).group(1))
    fields = re.findall(r"pub (\w+): Opaque", VISITORS.read_text(encoding="utf-8"))
    if exchange != fields or len(fields) != 59:
        bad.append("Rust EXCHANGE_FIELDS differ from the matched Exchange record")
    aliases = re.findall(r'#\[serde\(alias = "(\w+)"\)\]\s*pub (\w+):', VISITORS.read_text(encoding="utf-8"))
    rust = re.findall(r'\("(\w+)", (\d+)\)', re.search(r"EXCHANGE_ALIASES.*?\];", src, re.S).group(0))
    if [(a, fields.index(f)) for a, f in aliases] != [(a, int(i)) for a, i in rust]:
        bad.append("Rust EXCHANGE_ALIASES")
    return bad


def main():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(blob).hexdigest() != SHA256:
        sys.exit("target digest mismatch")
    image = x86_115.Image(blob)
    bad = check(blob, image) + reader_tables()
    for line in bad:
        print("FAIL", line)
    print(f"matchers={len(MATCHERS)} names=16 texts={len(TEXTS)} reader_tables=3 failures={len(bad)}")

    # Controls: each perturbation must be detected.
    o = image.offset(0x3BD3AD0)
    controls = {
        "name byte (ctx -> ctz)": (o + 0x1E, 0x7A),
        "returned index (cls -> 2)": (image.offset(0x3BD3C81), 0x02),
        "default index (0x10 -> 0x11)": (o + 4, 0x11),
        "length text (16 -> 17)": (blob.index(b"struct Locus with 16 elements") + 19, ord("7")),
    }
    caught = 0
    for what, (at, value) in controls.items():
        mutated = bytearray(blob)
        mutated[at] = value
        if check(mutated, image):
            caught += 1
        else:
            print("CONTROL MISSED", what)
    print(f"controls caught {caught}/{len(controls)}")
    sys.exit(1 if bad or caught != len(controls) else 0)


if __name__ == "__main__":
    main()
