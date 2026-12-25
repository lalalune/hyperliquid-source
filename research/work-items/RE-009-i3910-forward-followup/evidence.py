"""Validate frozen ET_REL sections, the independent inspection link and child edges."""
from collections import Counter
import struct

from extract import FORWARD, NEW, digest, refs, require


def disp(b, off):
    return struct.unpack_from("<i", b, off)[0]


def matches(item, actual):
    raw = bytes.fromhex(item["body"])
    require(digest(raw) == item["sha256"], "changed ET_REL section")
    require(all(raw[o:o+4] == bytes(4) for o, *_ in item["fields"]), "nonzero placeholder")
    return len(actual) == len(raw) and refs.uc.same_code(raw, [(o, 4) for o, *_ in item["fields"]], actual)


def linked(obj, lld):
    root = bytes.fromhex(lld["body"])
    pc = int(lld["start"], 16)
    require(matches(obj, root), "linked caller changed")
    for (off, kind, _, _), edge in zip(obj["fields"], lld["links"], strict=True):
        ref = obj["targets"][str(off)]
        addr = pc + off + 4 + disp(root, off)
        require((edge["offset"], edge["kind"], edge["address"]) == (off, kind, hex(addr)),
                "linked relocation and encoded target")
        if kind == 9:
            require(edge["slot"] == hex(addr) and edge["dynamic"] == (6 if "undefined" in ref else 8),
                    "LLD GOT")
        if "undefined" in ref:
            require(edge["symbol"] == ref["undefined"] == edge["import"], "linked import")
            if kind == 4:
                stub = bytes.fromhex(edge["stub"])
                require(edge["dynamic"] == 7 and stub[:2] == b"\xff\x25" and len(stub) == 6
                        and hex(addr+6+disp(stub, 2)) == edge["slot"], "linked PLT")
            continue
        dest = int(edge["symbol_base"], 16) + edge["addend"] + 4
        require(edge["final"] == hex(dest) and (kind == 9 or dest == addr), "LLD callee")
        require(edge["final"] in edge["copies"] and matches(ref, bytes.fromhex(edge["body"])),
                "linked callee extent")
        if off == 388:
            require(len(set(edge["copies"])) == 2 and edge["symbol"] == "", "two local definitions")
        else:
            require(ref["name"] == edge["symbol"], "linked symbol name")


def direct(target, obj, row):
    require(row["sha256"] == obj["sha256"] and row["symbol"] == "route" and obj["members"] == 372,
            "one caller")
    for (off, kind, _, _), edge in zip(obj["fields"], row["fields"], strict=True):
        item = obj["targets"][str(off)]
        require((off, kind, 0) == (edge["offset"], edge["kind"], edge["delta"]), "field type")
        addr, name = target.destination(FORWARD, off, kind, 0)
        if name:
            require(item == edge["compiled"] == {"undefined": name}
                    and edge["class"] == "symbol", "target import")
            continue
        size = target.elf.fdes[addr]["end"] - addr
        require(matches(item, target.read(addr, size)) and edge["class"] == "code", "direct code")
        require(edge["compiled"] == dict(size=size, fields=[x[0] for x in item["fields"]],
                                         sha256=item["sha256"], function=refs.plain(item["name"])),
                "compiler summary")


def nested(target, off, item, addr, name):
    result = dict(offset=off, target=name or hex(addr))
    if "undefined" in item:
        label = item["undefined"]
        if not name:
            require(addr == refs.placer.JEMALLOC[label.removeprefix("_rjem_")], "allocator identity")
        else:
            require(label == name, "nested import")
        return dict(result, status="symbol", symbol=label)
    n = target.elf.fdes[addr]["end"] - addr
    actual = target.read(addr, n)
    same = matches(item, actual)
    status = "body" if same else "different"
    tls = [o for o, k, *_ in item["fields"] if k == 19]
    if tls:
        require(not same and tls == [34] and addr == 0x5baafe0, "unexpected TLS relaxation")
        masks = [(o-4, 16) if k == 19 else (o, 4) for o, k, *_ in item["fields"]]
        require(refs.uc.same_code(bytes.fromhex(item["body"]), masks, actual), "TLSGD sequence")
        status = "TLS relaxation only"
    return dict(result, compiler_bytes=len(item["body"])//2, target_bytes=n, status=status,
                compiler_sha256=item["sha256"], target_sha256=digest(actual))


def anchor(target, addr, field, item):
    table = addr + field + 4 + target.node.displacement(addr+field)
    source = bytes.fromhex(item["body"])
    found = target.read(table, len(source))
    row = dict(address=hex(table), raw=found.hex())
    if field == 7:
        require(target.section(table) == ".rodata" and source == bytes(20), "jump table")
        arms = []
        for i, (off, kind, add) in enumerate(item["fields"]):
            require((off, kind) == (4*i, 2) and table + disp(found, off) == addr + add - off,
                    "transaction jump table relative offset")
            arms.append(add-off)
        require(len(arms) == 5, "all transaction tags")
        return dict(row, arms=arms)
    require(target.section(table) == ".data.rel.ro" and source == found == struct.pack("<5Q", 0, 24, 8, 0, 0),
            "cache descriptor")
    methods = []
    for (off, kind, add, _, method), expected, call in zip(item["fields"], (24, 32), (27, 26), strict=True):
        require((off, kind, add) == (expected, 1, 0), "closure table slot")
        entry = target.node.pointer[table+off]
        at = entry+call
        got = at+4+target.node.displacement(at)
        require(target.read(at-2, 2) == b"\xff\x15" and got == 0x64df880, "header target method")
        methods.append(dict(nested(target, off, method, entry, None), slot=hex(got),
                            calls=hex(target.node.pointer[got])))
    return dict(row, methods=methods)


def children(target, obj, row):
    out = {}
    for off in NEW:
        item = obj["targets"][str(off)]
        pc = int(next(f for f in row["fields"] if f["offset"] == off)["to"], 16)
        edges = []
        group = dict(start=hex(pc), fields=edges)
        out[str(off)] = group
        for pos, kind, add, _ in item["fields"]:
            require(add == -4, "unexpected addend")
            if kind == 2:
                group["anchor"] = anchor(target, pc, pos, item["anchor"])
            else:
                edges.append(nested(target, pos, item["children"][str(pos)],
                                    *target.destination(pc, pos, kind, 0)))
        group["counts"] = dict(Counter(edge["status"] for edge in edges))
    require(out["228"]["counts"] == {"body": 5}, "transaction initializers")
    require(out["369"]["counts"] == {"TLS relaxation only": 1} and
            all(m["status"] == "different" for m in out["369"]["anchor"]["methods"]), "header limits")
    require(out["388"]["counts"] == {"symbol": 6, "body": 5, "different": 9}, "cleanup limits")
    return out
