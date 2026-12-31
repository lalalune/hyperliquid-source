"""RE-009. Resolve the three checkpoint scanners' sorted-name diagnostics."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
SCAN = HERE.parent / "RE-009-node115-checkpoint-scan-errors"
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, load_image, relative, require, sha, signed

# scanner, set callback operand, set, entries, next, quote, both failure sites
CHAINS = [
    (0x25d3f20, 0x25d47ae, 0x23377f0, 0x25f8440, 0x2389250, 0x2d48220, 0x642fbc0, 0x642e318),
    (0x4468e30, 0x446968e, 0x457dcf0, 0x41c6d50, 0x37c69d0, 0x44dbc00, 0x646ebd8, 0x646aa60),
    (0x59ffa30, 0x5a002be, 0x5431b10, 0x50ede10, 0x513d6b0, 0x4f0d8d0, 0x64a3718, 0x64a2068),
]
LEFT, RIGHT, COMMA, NEWLINE, END = 0x46eadb, 0x46e84c, 0x46e7bb, 0x46e7c7, 0x46e7c2
TEXT = {LEFT: b"{", RIGHT: b"}", COMMA: b", ", NEWLINE: b"\n", END: b",\n",
        0x46eadc: b"[", 0x46e84e: b"]"}
PAD, UNWRAP, DEBUG = 0x64078f8, 0x64df830, 0x64df700
MSG = b"\x18no checkpoints to load: \xc0\0"


def fixture(root):
    for count in [0, 1, 11, 12, 23, 144, 1024]:
        names = [f"checkpoint/{n:04}x" for n in reversed(range(count))]
        if count > 1:
            names.extend(['checkpoint/"', 'checkpoint/\n', 'checkpoint/雪', names[0]])
        items = [json.dumps(n, ensure_ascii=False, sort_keys=True) for n in sorted(set(names))]
        single = "{" + ", ".join(items) + "}"
        pretty = "{\n" + "".join("    "+s+",\n" for s in items) + "}" if items else "{}"
        for mode, want in [("names", "no checkpoints to load: "+single+"\n"+pretty),
                           ("traverse", single)]:
            got = subprocess.check_output([root / mode / "scan_debug", *names], text=True)
            require(got == want+"\n", f"{mode} {count}")
    print("Sorted diagnostics and iteration passed at 0/1/11/12/23/144/1024 plus duplicates and escapes")


class Build:
    def __init__(self, root):
        binary = root / "scan_debug"
        live = {n: int(sz, 16) for _, sz, t, n in
                (s.split() for s in subprocess.check_output(
                    ["nm", "-S", "--defined-only", binary], text=True).splitlines()
                 if len(s.split()) == 4) if t in ("t", "T")}
        self.defs = {}
        self.funcs = {}
        for file in sorted(root.glob("scan_debug.*.rcgu.o")):
            obj = Object(file.read_bytes())
            for name, sec, pos in obj.labels:
                if sec and not name.startswith("."):
                    self.defs.setdefault(name, []).append((obj, sec, pos))
            for key, (name, body, _) in obj.functions.items():
                if live.get(name) == len(body):
                    self.funcs.setdefault(name, []).append((obj, key, 0))

    def function(self, token, width):
        result, = [p for name, group in self.funcs.items() if token in name
                   for p in group if len(p[0].functions[p[1]][1]) == width]
        return result

    def follow(self, parent, offset):
        obj, key, base = parent
        (_, _, a, (name, sec, pos)), = [e for e in obj.edges(key) if e[0] == base+offset]
        if sec:
            return obj, sec, pos
        result, = self.defs[name]
        return result


def check(im, rel, build, pair, edge, dest, calls, locations):
    off, kind, add, (label, _, _) = edge
    info = dict(offset=off, address=dest, symbol=label)
    require(add == -4, "operand addend")
    if dest in calls:
        require(kind == 4 and build.follow(pair, off) == calls[dest], f"callee {dest:#x}")
    elif dest in (UNWRAP, DEBUG):
        tag, va = ("unwrap_failed", 0x1680c10) if dest == UNWRAP else ("Debug3fmt", 0x1689750)
        require(kind == 9 and tag in label and rel[dest] == va, "GOT target")
        info["resolved"] = va
    else:
        require(kind == 2, "expected RIP data")
        target = build.follow(pair, off)
        owner, sec, pos = target
        raw = owner.data[sec][pos:]
        if dest == PAD:
            header = struct.pack("<3Q", 0, 24, 8)
            require(raw[:24] == at(im, PAD, 24) == header, "padding writer layout")
            methods = [(0x1686bd0, "write_str"), (0x1686b70, "write_char"), (0x168aa10, "write_fmt")]
            for i, (addr, token) in enumerate(methods):
                ix = 24+8*i
                (_, k, a, ref), = [e for e in owner.edges(sec) if e[0] == pos+ix]
                require(k == 1 and a == 0 and token in ref[0] and rel[PAD+ix] == addr, "writer slot")
            info["methods"] = methods
        elif dest in locations:
            loc = ("library/alloc/src/collections/btree/navigate.rs", *locations[dest])
            require(im.location(dest, rel) == loc and raw[8:24] == at(im, dest+8, 16), "failure site")
            data, key, start = build.follow(target, 0)
            (_, k, a, _), = [e for e in owner.edges(sec) if e[0] == pos]
            size = int.from_bytes(raw[8:16], "little")
            require(k == 1 and data.data[key][start+a:start+a+size] == at(im, rel[dest], size),
                    "navigate.rs")
            info["location"] = loc
        else:
            value = TEXT[dest]
            require(raw.startswith(value) and at(im, dest, len(value)) == value, "punctuation")
    return info


def run(root):
    im = load_image()
    rel = im.relative()
    fixture(root)
    build = Build(root / "names")
    second = Build(root / "traverse")
    formatter = build.function("scan_debug5error17", 44)
    msg, key, pos = build.follow(formatter, 24)
    require(msg.data[key][pos:].startswith(MSG) and at(im, 0x435937, len(MSG)) == MSG, "format text")
    names = build.follow(formatter, 12)
    wrong = build.follow(build.function("scan_debug8borrowed17", 51), 19)
    entries = build.follow(names, 134)
    require(wrong != names and build.follow(wrong, 134) == entries, "reference control")
    key_iter = build.follow(entries, 76)
    string = build.follow(entries, 168)
    nxt = second.function("btree..map..Iter", 534)
    for pair, width, token in [(names, 181, "Debug"), (entries, 585, "DebugSet7entries"),
                               (key_iter, 502, "btree..map..Iter"), (string, 20, "Debug")]:
        obj, sec, p = pair
        name, code, _ = obj.functions[sec]
        require(p == 0 and token in name and pair == build.function(name, width), "live symbol")
    rows, blob, windows = [], bytearray(), []
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)

    def add(va, role, name, body, masks, edges, credit=True):
        _, end = im.exact_fde(va)
        raw = at(im, va, end-va)
        decoded = list(decoder.disasm(raw, va))
        require(sum(i.size for i in decoded) == len(raw), "full FDE decode")
        result = compare(body, raw, masks) if len(raw) == len(body) else None
        if edges:
            require([e["offset"] for e in edges] == [m["offset"] for m in masks], "all masks bound")

            def qualified(data):
                return (compare(body, data, masks)["relocation_qualified"] and
                        all(va+e["offset"]+4+signed(data, e["offset"]) == e["address"] for e in edges))

            require(qualified(raw), f"linked operands {va:#x} {result} {edges}")
            for j in range(len(raw)):
                changed = bytearray(raw)
                changed[j] ^= 1
                require(not qualified(bytes(changed)), f"changed byte at {va+j:#x}")
        else:
            require(not credit and (result is None or
                    len(result["non_relocation_difference_offsets"]) == 13), "negative control")
        if credit:
            windows.append(dict(start=va, end=end))
        print(hex(va), role, len(raw), len(body), result["raw_equal_bytes"] if edges else "excluded")
        rows.append(dict(start=va, end=end, role=role, instructions=len(decoded), symbol=name,
                         target_hex=raw.hex(), target_body_sha256=sha(raw), source_offset=len(blob),
                         source_size=len(body), source_body_sha256=sha(body), comparison=result,
                         relocations=masks, bindings=edges))
        blob.extend(body)

    for scan, site, fmt, write, step, quote, first, last in CHAINS:
        require(im.fde(site)[0] == scan and relative(im, site, b"\x48\x8d\x05") == fmt and
                relative(im, site+12, b"\x48\x8d\x05") == 0x435937, "scan callback")
        calls = {write: entries, step: key_iter, quote: string}
        locs = {first: (534, 47), last: (161, 36)}
        for va, tag, program, pair, dests in [
            (fmt, "set", build, names, (LEFT, write, RIGHT)),
            (write, "entries", build, entries, (step, COMMA, quote, NEWLINE, PAD, quote, END,
                                               step, END, step, COMMA, quote, PAD, quote)),
            (step, "next", second, nxt, (first, UNWRAP, last, UNWRAP)),
            (quote, "quoted input", build, string, (DEBUG,)),
            (step, "names next", build, key_iter, ()),
            (fmt, "borrowed set", build, wrong, ()),
        ]:
            obj, key, _ = pair
            symbol, code, relocs = obj.functions[key]
            masks = [dict(offset=o, kind=k, addend=a) for o, k, a in relocs]
            bindings = [check(im, rel, program, pair, e, addr, calls, locs)
                        for e, addr in zip(obj.edges(key), dests, strict=True)] if dests else []
            add(va, tag, symbol, code, masks, bindings, tag in ("set", "entries", "next"))

    # The first scanner also has a separate debug list of borrowed paths.
    # Reuse the checked compiler output for the EVM scanner, rebinding its
    # list vtable and double-reference element callback to this caller.
    require(relative(im, 0x25d45ee, b"\x48\x8d\x05") == 0x23203c0 and
            relative(im, 0x25d45fa, b"\x48\x8d\x05") == 0x436987, "rejected paths")
    previous = json.loads((SCAN / "records.json").read_text())
    require(previous["target_sha256"] == SHA256, "same target")
    source = bytes.fromhex((SCAN / "rebuilt.hex").read_text())
    for before, va, role, targets in [
        (0x3d9e9c0, 0x23203c0, "rejected", (0x46eadc, 0x6433500, 0x64dfa40, 0x46e84e)),
        (0x44dbb60, 0x2d49480, "reference", (DEBUG,)),
    ]:
        old, = [r for r in previous["records"] if r["start"] == before]
        start = old["source_offset"]
        code = source[start:start+old["source_size"]]
        require(sha(code) == old["source_body_sha256"] and
                old["comparison"]["relocation_qualified"], "earlier scan build")
        edges = []
        for e, dest in zip(old["bindings"], targets, strict=True):
            new = dict(offset=e["offset"], symbol=e["symbol"], address=dest)
            if dest == 0x6433500:
                require(at(im, dest, 24) == at(im, 0x6482240, 24) == struct.pack("<3Q", 0, 8, 8)
                        and e["destination"] == 0x6482240 and rel[dest+24] == 0x2d49480
                        and rel[0x6482258] == 0x44dbb60, "borrowed list slot")
                new["method"] = 0x2d49480
            elif dest in TEXT:
                require(e["destination"] == dest and at(im, dest, 1) == TEXT[dest], "list delimiters")
            else:
                method = 0x167e150 if dest == 0x64dfa40 else 0x1689750
                require(e["destination"] == dest and rel[dest] == e["resolved"] == method, "list call")
                new["resolved"] = method
            edges.append(new)
        add(va, role, old["symbol"], code, old["relocations"], edges)
    return dict(target_sha256=SHA256, records=rows, windows=windows), blob.hex()+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(SHA256, "Capstone", cs.__version__)
    report, code = run(args.directory)
    for filename, text in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", code)]:
        path = HERE / filename
        if args.write:
            path.write_text(text)
        require(path.read_text() == text, path.name)
