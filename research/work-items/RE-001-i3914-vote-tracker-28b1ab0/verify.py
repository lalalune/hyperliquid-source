"""Static RE-001 #3914 comparison of the #115 two-address vote tracker."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

START, END = 0x28B1AB0, 0x28B2F10
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT = {0x64DFB50: ("memcmp", "memcmp"), 0x64DF4A0: ("je_sdallocx", 0x635de30),
       0x64DF520: ("panic_const_add_overflow", 0x1681da0),
       0x64DF848: ("panic_const_sub_overflow", 0x1681e40),
       0x64DF830: ("unwrap_failed", 0x1680c10), 0x64DF4C0: ("panic_in_cleanup", 0x1680cab)}


def check(ok, what):
    if not ok:
        raise ValueError(what)


def digest(blob):
    return sha256(blob).hexdigest()


def decode(blob, addr):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = list(md.disasm(blob, addr))
    check(sum(i.size for i in ins) == len(blob), "incomplete decode")
    return ins


def calls(instructions):
    return [i for i in instructions if i.mnemonic == "call"]


def fields_for(body, refs):
    mask = set()
    for pos, kind, addend, _ in refs:
        check(kind in (2, 4, 9) and 0 <= pos <= len(body)-4 and addend == -4, "field")
        check(body[pos:pos+4] == bytes(4), "unplaced displacement")
        mask.update(range(pos, pos+4))
    check(len(mask) == len(refs)*4, "field overlap")
    return mask


def report(image, objects):
    baseline, probe, helpers, trees = objects
    body = image.body(START, END-START)
    check(image.fdes[START]["end"] == END, "extent")
    raw, refs = bytes.fromhex(probe[0]), probe[1]
    target, candidate = decode(body, START), decode(raw, 0)
    fields_for(raw, refs)
    check(len(trees) == 2 and len(refs) == 43, "iterator or field count")
    by_offset = {r[0]: r for r in refs}
    rows, addresses, symbols = [], {}, {}
    for x, y in zip(calls(target), calls(candidate), strict=True):
        check(x.bytes[:-4] == y.bytes[:-4] and x.bytes[:-4] in (b"\xe8", b"\xff\x15"), "call form")
        dest = x.address + x.size + struct.unpack("<i", x.bytes[-4:])[0]
        off, kind, _, name = by_offset.pop(y.address+y.size-4)
        if kind == 9:
            check(x.size == 6 and dest in GOT, "unexpected GOT")
            suffix, expected = GOT[dest]
            check(name.endswith(suffix), "GOT role")
            if isinstance(expected, int):
                check(image.slots[dest] == hex(expected), "relative slot")
            else:
                rel = image.secs[".rela.dyn"]
                records = image.data[rel["offset"]:rel["offset"]+rel["size"]]
                info, = [i for a, i, add in struct.iter_unpack("<QQq", records) if a == dest and not add]
                check(info & 0xffffffff == 6 and list(image._symtab(".dynsym", ".dynstr"))[info >> 32][0]
                      == expected, "imported memcmp")
        else:
            check(x.size == 5 and kind == 4, "direct call")
            check((dest == 0x63f0a50 and name == "_Unwind_Resume") or
                  (dest in image.fdes and name in helpers), "missing function")
        check(addresses.setdefault(dest, name) == name and symbols.setdefault(name, dest) == dest,
              "inconsistent mapping")
        rows.append([hex(x.address), hex(y.address), hex(dest)])
    check(len(rows) == 39 and len(symbols) == 25, "call census")
    check(len(by_offset) == 4 and all(r[1] == 2 for r in by_offset.values()), "open PC32 fields")
    comparisons = {}
    for pc, name in sorted(addresses.items()):
        if name not in helpers:
            continue
        code, fields = helpers[name]
        code = bytes.fromhex(code)
        mask = fields_for(code, fields)
        size = image.fdes[pc]["end"] - pc
        actual = image.body(pc, size)
        diff = [i for i, (a, b) in enumerate(zip(code, actual)) if i not in mask and a != b]
        comparisons[hex(pc)] = dict(target_bytes=size, probe_bytes=len(code), fields=len(fields),
                                     target_sha256=digest(actual), probe_sha256=digest(code),
                                     first_unmasked_difference=diff[0] if diff else None,
                                     equal_outside_fields=len(code) == size and not diff)
    check(len(comparisons) == len(helpers) == 18, "helper census")
    return dict(target_sha256=SHA, target_body_sha256=digest(body), start=hex(START), end=hex(END),
                baseline_bytes=len(bytes.fromhex(baseline[0])), probe_bytes=len(raw),
                target_instructions=len(target), probe_instructions=len(candidate),
                probe_sha256=digest(raw), distinct_destinations=len(symbols), calls=rows,
                names={hex(k): v for k, v in addresses.items()}, comparisons=comparisons)


EXPECTED_OFFLINE_LOG_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'pyelftools 0.33 capstone 5.0.7', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '0x28b1ab0..0x28b2f10 partial, 5216 target bytes vs 5251 probe bytes', '39 calls, 25 destinations including 6 GOT slots', '11 of 18 helper bodies equal outside relocation fields', 'baseline and two clean object builds verified']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    data = (ROOT / uc.TARGET).read_bytes()
    check(digest(data) == SHA, "wrong node")
    image = uc.Image(data)
    objects = json.loads((HERE / "objects.json").read_bytes())
    if args.rebuild:
        import build
        fresh = json.loads(json.dumps(build.rebuild(), default=bytes.hex))
        check(fresh == objects, "compiler output drift")
    result = report(image, objects)
    check(result == json.loads((HERE / "records.json").read_bytes()), "call or helper drift")
    print(f"{SHA}  {uc.TARGET}")
    print("0x28b1ab0..0x28b2f10 partial, 5216 target bytes vs 5251 probe bytes")
    print("39 calls, 25 destinations including 6 GOT slots")
    print("11 of 18 helper bodies equal outside relocation fields")
    if args.rebuild:
        print("baseline and two clean object builds verified")


if __name__ == "__main__":
    main()
