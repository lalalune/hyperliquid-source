#!/usr/bin/env python3
"""Check the node #115 bytes behind the README: which nonce ring and which
Locus `ust` row the action inside a `multiSig` uses, how the signer record
gets from 0x5921e20 to the admission 0x54848e0, and how the inner action is
then executed.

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
    # the signer record, from 0x5921e20 to 0x54848e0, all below 0x5486610
    0x548666B: (0x564B5F0, "0x5486610: first the signers of all bundles ..."),
    0x564B64F: (0x5B5B8F0, "... 0x564b5f0"),
    0x5B5B99E: (0x5B38500, "... 0x5b5b8f0"),
    0x5B38631: (0x5618890, "... 0x5b38500"),
    0x5618914: (0x564BC00, "... 0x5618890"),
    0x564BCC8: (0x5B5C380, "... 0x564bc00"),
    0x5B5C3C0: (0x57C3BC0, "... 0x5b5c380"),
    0x57C3C5E: (0x5B3C230, "... 0x57c3bc0"),
    0x5B3C490: (0x5921E20, "... 0x5b3c230, the only call of 0x5921e20"),
    0x54866BE: (0x5961480, "0x5486610: then the admissions, bundle by bundle ..."),
    0x59614C4: (0x58679A0, "... 0x5961480"),
    0x5867B6F: (0x548C8E0, "0x58679a0: the records are sorted into four groups ..."),
    0x5867BCF: (0x5B31FC0, "... and passed on"),
    0x5B3206C: (0x5867480, "... 0x5b31fc0"),
    0x5867742: (0x54848E0, "... 0x5867480, the only call of 0x54848e0"),
    # execution on the replay path
    0x5484F4D: (0x55F4D60, "admission: dispatch ..."),
    0x55F50B4: (0x54A3A00, "0x55f4d60: the central switch ..."),
    0x55F5281: (0x54A3A00, "... also on the counted path"),
    0x54A42CD: (0x5536770, "0x54a3a00: arm 52"),
    0x5536D3F: (0x4E10080, "0x5536770: the assets of the inner action"),
    0x5536D8F: (0x5551140, "0x5536770: first shared gate"),
    0x5536DD6: (0x5551540, "0x5536770: second shared gate"),
    0x5536E14: (0x55F99B0, "0x5536770: the switch for inner actions"),
    # the other copy of the dispatcher, 0x2bda7c0, is not on that path
    0x2C129F7: (0x2BDBAA0, "other copy, arm 52: the switch for inner actions"),
}
# calls through R_X86_64_RELATIVE slots: site -> (slot, target)
SLOT_CALLS = {
    0x5484BA8: (0x64E7EE8, 0x3BE7E80, "admission 0x54848e0: the nonce ring of the key at rsp+0x1d0"),
    0x3D38688: (0x64E4F20, 0x36C5A80, "0x3d38680: the weight of the inner action"),
    0x5536BC1: (0x64E7A78, 0x36C30F0, "0x5536770: may a restricted user do the inner action"),
}
# The only direct calls (e8/e9 rel32) of these functions; no relocation names them.
CALLERS = {
    0x54848E0: [0x5867742], 0x5867480: [0x5B3206C], 0x5B31FC0: [0x5867BCF], 0x58679A0: [0x59614C4],
    0x5961480: [0x54866BE], 0x5921E20: [0x5B3C490], 0x5536770: [0x54A42CD], 0x55F99B0: [0x5536E14, 0x55FA757],
    0x2BDA7C0: [0x2704C0C, 0x2704C54, 0x2C69574, 0x2C69744, 0x2C719C3], 0x2BDBAA0: [0x2BDC843, 0x2C129F7],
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
    # 0x5b3c230 writes one 0x90-byte element per action (r12 = element + 0x22)
    0x5B3C48D: ("4889de", "rbx, the action, is the second argument of 0x5921e20"),
    0x5B3C63B: ("49895c24de", "element +0: the action ..."),
    0x5B3C640: ("49894424ee", "... +0x10: its index ..."),
    0x5B3C645: ("6645897c24fe", "... +0x20: the status of 0x5921e20's result ..."),
    0x5B3C65F: ("410f110424", "... +0x22: what follows the status"),
    0x5B3C69B: ("4981c490000000", "next element"),
    0x548CA07: ("450fb77d90", "0x548c8e0 reads the status at element +0x20"),
    # 0x5867480 takes such elements
    0x5867566: ("ba90000000", "an element of 0x90 bytes ..."),
    0x586756B: ("488dbc2460020000", "... is copied to rsp+0x260"),
    0x5867592: ("4c8bb42460020000", "r14 = the action at element +0 ..."),
    0x586772F: ("4c89f2", "... is the third argument of admission"),
    0x5867732: ("488d8c2480020000", "the fourth is element +0x20, the record of 0x5921e20"),
    # execution: 0x54848e0 -> 0x55f4d60 -> 0x54a3a00 -> arm 52 -> 0x55f99b0
    0x5484E08: ("498d7c2410", "admission: the action body (outer action +0x10), kept at rsp+0x18"),
    0x5484F38: ("488b542408", "dispatch gets the account ..."),
    0x5484F3D: ("488b4c2418", "... and the action body"),
    0x55F4D71: ("4989cc", "0x55f4d60: r12 = action"),
    0x55F4D74: ("4989d7", "0x55f4d60: r15 = account"),
    0x55F50AE: ("4c89fa", "0x55f4d60 passes the account ..."),
    0x55F50B1: ("4c89e1", "... and the action"),
    0x55F527B: ("4c89fa", "0x55f4d60 passes the account (counted path) ..."),
    0x55F527E: ("4c89e1", "... and the action"),
    0x54A3A11: ("4989cf", "0x54a3a00: r15 = action"),
    0x54A3A14: ("4989d4", "0x54a3a00: r12 = account"),
    0x92695C: ("31dab704", "jump table 0x92688c, entry 52: 0x54a42bd"),
    0x54A42BD: ("4983c708", "arm 52: action +8 ..."),
    0x54A42C7: ("4c89e2", "... with the account"),
    0x5536781: ("48898c2488000000", "0x5536770: action +8 is kept ..."),
    0x553679B: ("4889542428", "... and the account"),
    0x5536BBA: ("4c8b7b18", "the inner action (+0x18) ..."),
    0x5536E0C: ("4d89f8", "... is what the inner switch executes ..."),
    0x5536E0F: ("4c8b4c2428", "... for that account"),
    0x55F99C1: ("4d89cd", "0x55f99b0: r13 = account"),
    0x55F99C4: ("4d89c4", "0x55f99b0: r12 = inner action"),
    # the other copy
    0x2C129EE: ("4889ee", "other copy: action +8 ..."),
    0x2C129F1: ("4c89fa", "... and the account go to the inner switch"),
    0x2BDBAB4: ("4989d5", "0x2bdbaa0: r13 = account"),
    0x2BDBABA: ("4c8b6618", "0x2bdbaa0: the inner action at +0x18"),
}


def callers(image, targets):
    """Sites of every `call rel32` and `jmp rel32` pattern in .text that leads to a target."""
    base, text = image.text_bytes()
    text = bytes(text)
    found = {target: [] for target in targets}
    for opcode in (b"\xe8", b"\xe9"):
        o = text.find(opcode)
        while 0 <= o < len(text) - 4:
            target = base + o + 5 + struct.unpack_from("<i", text, o + 1)[0]
            if target in found:
                found[target].append(base + o)
            o = text.find(opcode, o + 1)
    return {target: sorted(sites) for target, sites in found.items()}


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
    if callers(image, CALLERS) != CALLERS:
        sys.exit("the callers differ")
    if named := set(CALLERS) & set(rel.values()):
        sys.exit("a relocation names %s" % sorted(map(hex, named)))
    offsets = [at(a) + 4 for a in CALLS] + [at(a) + 5 for a in SLOT_CALLS] + \
        [at(a) + len(w) // 2 - 1 for a, (w, _) in CODE.items()]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at, rel)) != 1:
            sys.exit("a flip at %#x is not caught exactly once" % offset)
        changed[offset] ^= 1
    n = len(CALLS) + len(SLOT_CALLS) + len(CODE)
    print("anchors %d match; %d flips each caught once; callers of %d functions are as listed" % (n, len(offsets), len(CALLERS)))


if __name__ == "__main__":
    main()
