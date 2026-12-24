#!/usr/bin/env python3
"""Check the node #115 bytes behind the README: which nonce ring and which
Locus `ust` row the action inside a `multiSig` uses.

Static: the target is only read; it is never executed. Every anchor must
match, and each meaningful byte (the last byte of every code anchor, the last
displacement byte of every call) is flipped once: each flip must break
exactly one anchor.
"""
import hashlib
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# direct calls: site -> target
CALLS = {
    0x5921EA3: (0x4D90EE0, "0x5921e20: a multiSig goes to 0x4d90ee0 in place of 0x4d907c0"),
    0x4D9115D: (0x4717440, "0x4d90ee0: hash of the outer signer with the ust hasher keys"),
    0x4D9116D: (0x3ED26E0, "0x4d90ee0: lookup in the ust index table"),
}
# calls through R_X86_64_RELATIVE slots: site -> (slot, target)
SLOT_CALLS = {
    0x5484BA8: (0x64E7EE8, 0x3BE7E80, "admission 0x54848e0: the nonce ring of the key at rsp+0x1d0"),
    0x3D38688: (0x64E4F20, 0x36C5A80, "0x3d38680: the weight of the inner action"),
}
CODE = {
    # 0x4d90ee0 (rsi = the multiSig action, rdi = result)
    0x4D90F10: ("41813eba000000", "inner action tag 0xba (multiSig in multiSig) -> 0x121"),
    0x4D90EFE: ("f30f6f4634", "outerSigner at action +0x34 ..."),
    0x4D90F20: ("488b842408020000", "... compared with the key that signed (second stack argument) ..."),
    0x4D90F56: ("66c7032b01", "... else 0x12b"),
    0x4D90FB6: ("488d4820", "multiSigUser at action +0x20 ..."),
    0x4D90FC4: ("48894c2438", "... kept at rsp+0x38"),
    0x4D9110F: ("4c8d6634", "the ust lookup key is outerSigner (+0x34) ..."),
    0x4D9112B: ("488b8178090000", "... in Locus ust (row count +0x978) ..."),
    0x4D9114C: ("488bb9a0090000", "... hasher key 0 (+0x9a0) ..."),
    0x4D91153: ("488bb1a8090000", "... hasher key 1 (+0x9a8) ..."),
    0x4D9125F: ("66c7032c01", "... no row: 0x12c"),
    0x4D91511: ("488b4c2438", "success: multiSigUser ..."),
    0x4D91520: ("f30f7f4302", "... written at result +2 ..."),
    0x4D91525: ("66c703a201", "... with 0x1a2"),
    # 0x5921e20 (r14 = the key that signed, rbx = result)
    0x5921E31: ("4989ce", "r14 = fourth argument, the key that signed"),
    0x5921E41: ("817e10ba000000", "tag 0xba selects 0x4d90ee0"),
    0x5921E82: ("410f1006", "the key is copied ..."),
    0x5921E8B: ("4c8d542460", "... and passed by pointer ..."),
    0x5921EA0: ("4152", "... as the second stack argument"),
    0x5921ED2: ("3da2010000", "on 0x1a2 ..."),
    0x5921EDD: ("660f6f842430010000", "... the user from 0x4d90ee0's result ..."),
    0x5921EE6: ("660f7f0424", "... becomes the account at rsp ..."),
    0x5921EF6: ("e9f6020000", "... and joins the common path at 0x59221f1"),
    0x59222BF: ("0f114303", "result +3: the account ..."),
    0x59222C7: ("0f114317", "result +0x17: the account again ..."),
    0x59222D6: ("f3410f6f06", "result +0x2b: the key (r14) ..."),
    0x59222DB: ("f30f7f432b", "... stored"),
    0x59222E7: ("66c703a201", "... with 0x1a2"),
    # admission 0x54848e0 (rcx = such a result)
    0x548490C: ("488d4103", "the usage (ust) row is that of +3 ..."),
    0x5484A39: ("488b542408", "... hashed for the row lookup"),
    0x548492B: ("0f10412b", "the nonce ring is that of +0x2b ..."),
    0x548492F: ("0f298424d0010000", "... kept at rsp+0x1d0 ..."),
    0x5484B99: ("498dbef03a0000", "... in the ring map +0x3af0 ..."),
    0x5484BA0: ("488db424d0010000", "... looked up by that key"),
    # 0x3d38680: weight of a multiSig
    0x3D38684: ("488b7f18", "inner action at +0x18"),
    0x3D3868E: ("488b4b10", "signature count at +0x10 ..."),
    0x3D38696: ("4883d100", "... at least 1 ..."),
    0x3D3869A: ("48f7e1", "... times the inner weight"),
}


def check(data, at, rel):
    bad = []
    for address, (target, what) in CALLS.items():
        o = at(address)
        if data[o] != 0xE8 or address + 5 + struct.unpack_from("<i", data, o + 1)[0] != target:
            bad.append("%#x %s" % (address, what))
    for address, (slot, target, what) in SLOT_CALLS.items():
        o = at(address)
        if bytes(data[o:o + 2]) != b"\xff\x15" or address + 6 + struct.unpack_from("<i", data, o + 2)[0] != slot \
                or rel.get(slot) != target:
            bad.append("%#x %s" % (address, what))
    for address, (want, what) in CODE.items():
        want = bytes.fromhex(want)
        if bytes(data[at(address):][:len(want)]) != want:
            bad.append("%#x %s" % (address, what))
    return bad


def main():
    image = x86_115.load_image()
    data = image.blob
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    at, rel = image.offset, image.relative()
    if bad := check(data, at, rel):
        sys.exit("\n".join(bad))
    offsets = [at(a) + 4 for a in CALLS] + [at(a) + 5 for a in SLOT_CALLS] + \
        [at(a) + len(w) // 2 - 1 for a, (w, _) in CODE.items()]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at, rel)) != 1:
            sys.exit("a flip at %#x is not caught exactly once" % offset)
        changed[offset] ^= 1
    n = len(CALLS) + len(SLOT_CALLS) + len(CODE)
    print("anchors %d match; %d flips each caught once" % (n, len(offsets)))


if __name__ == "__main__":
    main()
