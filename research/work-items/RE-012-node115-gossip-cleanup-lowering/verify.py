"""Classify the 0x2cbfc40 panic landing pad and compare rebuilt panic roots.

Usage (repository root):
  python3 -B verify.py artifacts/node/115/hl-node [label=object.o ...]
With no objects only the native facts are checked. Each object must define
non_validator_gossip_error in a .text* section. Prints one JSON line per body.
"""
import difflib
import hashlib
import json
import subprocess
import sys
import tempfile

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, SIZE = 0x2CBFC40, 197
SYM = "non_validator_gossip_error"


def load_segments(path):
    out = subprocess.run(["readelf", "-lW", path], capture_output=True, text=True, check=True).stdout
    segs = []
    for line in out.splitlines():
        p = line.split()
        if p and p[0] == "LOAD":
            segs.append((int(p[1], 16), int(p[2], 16), int(p[4], 16)))
    return segs


def native_body(path):
    data = open(path, "rb").read()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit("input is not node #115")
    for off, va, size in load_segments(path):
        if va <= START < va + size:
            o = START - va + off
            return data[o:o + SIZE]
    raise SystemExit("start not mapped")


def object_body(path):
    out = subprocess.run(["objdump", "-h", path], capture_output=True, text=True, check=True).stdout
    secs = [p[1] for p in (l.split() for l in out.splitlines()) if len(p) > 2 and p[1].startswith(".text") and p[1].endswith("." + SYM)]
    if len(secs) != 1:
        raise SystemExit(f"{path}: expected one section for {SYM}, got {secs}")
    with tempfile.NamedTemporaryFile() as t:
        subprocess.run(["objcopy", "-O", "binary", f"--only-section={secs[0]}", path, t.name], check=True)
        return secs[0], open(t.name, "rb").read()


def insns(body):
    return list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, 0))


def key(i):
    masked = "rip" in i.op_str or i.mnemonic.startswith("j") or i.mnemonic == "call"
    return (i.mnemonic, "" if masked else i.op_str)


def features(body, ref):
    ins = insns(body)
    ks = [key(i) for i in ins]
    text = [(i.mnemonic, i.op_str) for i in ins]
    jt = any(m == "movsxd" and "*4]" in o for m, o in text) and any(m == "jmp" and not o.startswith("0x") for m, o in text)
    bt = any(m == "bt" for m, _ in text) and ("mov", "esi, 0x70003") in text
    rip_calls = [k for k, i in enumerate(ins) if i.mnemonic == "call" and "rip" in i.op_str]
    flag0 = sum(1 for k in rip_calls[1:] if k and text[k - 1] == ("xor", "edx, edx"))
    align1 = sum(1 for k in rip_calls[1:] if ("mov", "edx, 1") in text[max(0, k - 4):k])
    pad = next(k for k, i in enumerate(ins) if i.mnemonic == "ud2")
    row = {
        "bytes": len(body),
        "instructions": len(ins),
        "sha256": hashlib.sha256(body).hexdigest(),
        "switch": "bit-test" if bt else "jump-table" if jt else "compare-chain",
        "inline_release_calls": flag0,
        "deallocate_calls": align1,
        "panic_prologue_equal": ks[:pad + 1] == [key(i) for i in insns(ref)][: pad + 1] if ref else True,
    }
    if ref:
        sm = difflib.SequenceMatcher(a=[key(i) for i in insns(ref)], b=ks, autojunk=False)
        row["matched_instructions"] = sum(b.size for b in sm.get_matching_blocks())
        row["raw_equal"] = body == ref
    return row


NATIVE_SHA = "7636055d24544f7ae47ae4052cc56c79604b2db23ac3e595dad54091f7be5494"
MUTATIONS = [
    (0x5a, bytes.fromhex("03000700"), bytes.fromhex("03000600")),
    (0x4e, bytes.fromhex("13"), bytes.fromhex("14")),
    (0x79, bytes.fromhex("31d2"), bytes.fromhex("31f6")),
    (0x4b, bytes.fromhex("43"), bytes.fromhex("42")),
]


def structural(body):
    f = features(body, None)
    text = [(i.mnemonic, i.op_str) for i in insns(body)]
    return (f["bytes"] == 197 and f["instructions"] == 56 and f["switch"] == "bit-test"
            and ("cmp", "al, 0x13") in text and f["inline_release_calls"] == 2
            and f["deallocate_calls"] == 0 and ("cmovae", "eax, edx") in text)


def main():
    native = native_body(sys.argv[1])
    n = features(native, None)
    assert n["sha256"] == NATIVE_SHA, n
    assert structural(native), n
    if "--self-test" in sys.argv:
        controls = 0
        for at, old_b, new_b in MUTATIONS:
            m = bytearray(native)
            assert m[at:at + len(old_b)] == old_b, (at, bytes(m[at:at + len(old_b)]).hex())
            m[at:at + len(new_b)] = new_b
            assert not structural(bytes(m)), at
            controls += 1
        print(f"self-test: {controls}/{len(MUTATIONS)} controls fail closed")
        sys.argv.remove("--self-test")
    print(json.dumps({"label": "native-2cbfc40", **n}, sort_keys=True))
    for arg in sys.argv[2:]:
        label, path = arg.split("=", 1)
        sec, body = object_body(path)
        print(json.dumps({"label": label, "section": sec, **features(body, native)}, sort_keys=True))


if __name__ == "__main__":
    main()
