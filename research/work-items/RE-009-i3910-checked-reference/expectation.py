"""Controlled correction of one diagnostic in the alternate visitor model."""
import argparse
from copy import deepcopy
from pathlib import Path
import struct

import check as c
from check import require, uc

MAP, VTABLE, METHOD = 0x27270F0, 0x6439758, 0x2772FF0
MESSAGE = b"a map or a sequence of tuples"
OLD = b"a map"


def map_edge(z):
    child, = (q for q in z["children"] if q["record"]["start"] == hex(MAP))
    ref, edge = child["record"]["fields"][0], child["live"]["edges"][0]
    require(ref["offset"] == 0x27 and ref["to"] == hex(VTABLE) and ref["kind"] == 2, "map diagnostic")
    require(edge["pointers"][0][0] == 24, "expecting method slot")
    return ref, edge


def capture(z, binary):
    link = c.Link(binary, [])
    require(c.digest(link.img.data) == z["elf_sha256"], "map link digest")
    ref, edge = map_edge(z)
    address = link.pointer(int(edge["to"], 16)+24)
    n = link.img.fdes[address]["end"] - address
    raw = link.img.body(address, n)
    rel, = [(pc-address, list(q)) for pc, q in link.rels.items() if address <= pc < address+n]
    at, (_, _, sym, add) = rel
    location = sym + add + 4
    length, = struct.unpack_from("<I", raw, at+5)
    return dict(source=address, body=raw.hex(), field=rel, location=location,
                message=link.read(location, length).hex(), unwind=c.frame(link.img.frame(address)))


def replay(target, before, after, evidence, verbose=True):
    c.replay(target, before)
    c.replay(target, after)
    original = c.comparable(before)
    helper, = (h for h in original[1:] if h[0]["start"] == hex(MAP))
    require(helper[0]["fields"][0]["class"] == "other", "original mismatch")
    helper[0]["fields"][0]["class"] = "data"
    require(original == c.comparable(after), "isolated reference change")
    require(target.node.pointer[VTABLE+24] == METHOD, "target formatter")
    n = target.elf.fdes[METHOD]["end"] - METHOD
    code = target.elf.body(METHOD, n)
    pos = METHOD + 18 + struct.unpack_from("<i", code, 14)[0]
    require(n == 25 and pos == 0x5f7437 and struct.unpack_from("<I", code, 19)[0] == 29 and
            target.read(pos, 29) == MESSAGE, "target diagnostic")
    for z, rec, text in zip((before, after), evidence, (OLD, MESSAGE), strict=True):
        f, e = map_edge(z)
        require(e["pointers"] == [[24, rec["source"]]], "method pointer")
        raw = bytes.fromhex(rec["body"])
        at, (kind, _, sym, add) = rec["field"]
        require((at, kind) == (14, 2) and sym + add + 4 == rec["location"] ==
                rec["source"] + at + 4 + struct.unpack_from("<i", raw, at)[0], "linked text")
        require(bytes.fromhex(rec["message"]) == text and struct.unpack_from("<I", raw, 19)[0] == len(text),
                "diagnostic length and bytes")
        require(uc.same_code(raw, [(14, 4), (19, 4)], code), "formatter structure")
        require(uc.same_code(raw, [(14, 4)], code) == (text == MESSAGE), "diagnostic width change")
        require(rec["unwind"]["range"] == n, "linked formatter extent")
        if verbose:
            print(f'{MAP:#x}+0x27 {f["class"]} {e["to"]}+24 -> {rec["source"]:#x}, {text!r}')


def main():
    args = argparse.ArgumentParser(allow_abbrev=False)
    args.add_argument("--built", type=Path)
    args.add_argument("--self-test", action="store_true")
    opts = args.parse_args()
    target = c.refs.Target()
    c.baseline(target)
    if opts.built:
        old = opts.built/"primary/visitor"
        new = opts.built/"map/visitor"
        for source in ("main.rs", "state.rs", "node.rs"):
            text = (old/source).read_bytes()
            if source == "state.rs":
                require(text.count(b'f.write_str("a map")') == 1, "one old diagnostic")
                text = text.replace(b'f.write_str("a map")', b'f.write_str("'+MESSAGE+b'")')
            require((new/source).read_bytes() == text, "changed more than one diagnostic")
        before = c.load(old/"capture.json")
        after = c.capture(target, c.A, new/"test", False)
        evidence = [capture(z, d/"test") for z, d in [(before, old), (after, new)]]
        c.write(new/"map.json", dict(after=after, evidence=evidence))
    else:
        before = c.recorded()[0][0]
        data = c.load(c.HERE/"map.json")
        after, evidence = data["after"], data["evidence"]
    replay(target, before, after, evidence)
    if opts.self_test:
        for i in range(2):
            for key in ("source", "location", "message"):
                bad = deepcopy(evidence)
                if key == "message":
                    bad[i][key] = "00"
                else:
                    bad[i][key] += 1
                try:
                    replay(target, before, after, bad, verbose=False)
                except ValueError:
                    continue
                raise ValueError("control accepted: " + key)
        print("PASS one changed classification among 47 primary and 87 helper fields, six controls refused")


if __name__ == "__main__":
    main()
