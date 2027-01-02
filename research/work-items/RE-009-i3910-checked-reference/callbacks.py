"""Trace both OnceCell initializer callbacks into this admission link's actual hash function."""
import argparse
from copy import deepcopy
from pathlib import Path
import struct

import check as c
from check import require, uc


def child(p, start):
    item, = (z for z in p["children"] if z["record"]["start"] == hex(start))
    return item["live"]


def capture(p, binary):
    link = c.Link(binary, [])
    require(c.digest(link.img.data) == p["elf_sha256"], "admission link")
    vtable = child(p, 0x43ccd70)["edges"][0]
    table = int(vtable["to"], 16)
    methods = []
    for offset, va in vtable["pointers"]:
        require(link.pointer(table+offset) == va, "linked vtable")
        size = link.img.fdes[va]["end"] - va
        names = [name for name, length in link.names[va] if length == size]
        fields = [(pc-va, list(rel)) for pc, rel in link.rels.items() if va <= pc < va+size]
        (at, rel), = fields
        code = link.img.body(va, size)
        slot = va + at + 4 + struct.unpack_from("<i", code, at)[0]
        methods.append(dict(offset=offset, source=va, names=sorted(names), at=at, relocation=rel,
                            slot=slot, got=list(link.got[slot]), body=code.hex(),
                            unwind=c.frame(link.img.frame(va))))
    return methods


def replay(target, p, methods):
    initializer = child(p, 0x43ccd70)
    table, wait = initializer["edges"]
    require(bytes.fromhex(table["data"]) == struct.pack("<5Q", 0, 24, 8, 0, 0), "OnceCell table header")
    dispatch = bytes.fromhex("ff502084c07409")
    require(target.read(0x5bab069, 7) == dispatch ==
            bytes.fromhex(wait["tls"]["linked"])[0x89:0x90], "FnMut dispatch at +32")
    header = child(p, 0x1426dc0)
    edge, = (e for e in p["live"]["edges"] if e["offset"] == 0x59)
    require(edge["to"] == header["source"], "admission hash destination")
    summaries = []
    for rec, (field, address, at, length) in zip(
            methods, [(24, 0x4354360, 27, 62), (32, 0x43ccdc0, 26, 65)], strict=True):
        require(rec["offset"] == field and [field, rec["source"]] in table["pointers"], "linked method pointer")
        require(target.node.pointer[0x6487df8+field] == address, "node method pointer")
        require(rec["at"] == at and rec["names"], "method field")
        code = bytes.fromhex(rec["body"])
        span = target.elf.fdes[address]["end"] - address
        require(span == length == len(code), "method range")
        node = target.elf.body(address, span)
        require(code[at-2:at] == b"\xff\x15" and uc.same_code(code, [(at, 4)], node), "callback code")
        for va, body, slot in [(rec["source"], code, edge["slot"]), (address, node, 0x64df880)]:
            require(va + at + 4 + struct.unpack_from("<i", body, at)[0] == slot, "callback displacement")
        k, name, value, add = rec["relocation"]
        require(k == 9 and name == edge["symbol"] and add == -4 and value == int(edge["to"], 16),
                "named hash relocation")
        require(rec["slot"] == edge["slot"] and rec["got"] == edge["got"] == [8, "", value] and
                target.node.pointer[0x64df880] == 0x1426dc0, "same hash implementation")
        expect = c.frame(target.elf.frame(address))
        actual = dict(rec["unwind"])
        tail = bytes.fromhex(actual.pop("cfa"))
        other = bytes.fromhex(expect.pop("cfa"))
        require(actual == expect and uc.trimmed(tail) == uc.trimmed(other), "callback unwind")
        what = "equal" if tail == other else "padding"
        summaries.append(f"+{field} {address:#x} {span} B, +{at:#x} -> 0x64df880 -> 0x1426dc0, {what} unwind")
    return summaries


def main():
    args = argparse.ArgumentParser(allow_abbrev=False)
    args.add_argument("--built", type=Path)
    args.add_argument("--self-test", action="store_true")
    opts = args.parse_args()
    target = c.refs.Target()
    c.baseline(target)
    saved = c.HERE / "callbacks.json"
    if opts.built:
        place = opts.built / "primary/admission"
        p = c.load(place/"capture.json")
        methods = capture(p, place/"test")
        c.write(place/"callbacks.json", methods)
    else:
        p = c.recorded()[0][1]
        methods = c.load(saved)
    c.replay(target, p)
    print(*replay(target, p, methods), sep="\n")
    if opts.self_test:
        for i in range(2):
            for key in ("slot", "source", "body"):
                bad = deepcopy(methods)
                if key == "body":
                    bad[i][key] = "00" + bad[i][key][2:]
                else:
                    bad[i][key] += 1
                try:
                    replay(target, p, bad)
                except ValueError:
                    continue
                raise ValueError("control accepted: " + key)
        print("PASS both linked callbacks reach the admission hash, six corruptions refused")


if __name__ == "__main__":
    main()
