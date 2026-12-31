"""RE-009. Resolve retry callees, delay formatting and per-build differences on #115."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / ("RE-009-node115-"+name)) for name in
                ("restore-height", "checkpoint-removal-retries")]
from verify_restore import Object, SHA256, at, compare, import_name, load_image, require, sha, signed, trace
from verify_retry import STRINGS, validate
from verify import relative

COPY, REMOVE = 0x15612a0, 0x1561530
LIST, ITEM, SHIM = 0x15eae30, 0x15ea310, 0x5cad7a0
ERROR, MSG = 0x14cc980, 0x14cbdd0
BEGIN, END = 0x467738, 0x467750
NAME, FMT = 0x15ebba0, 0x44b859
TIMER, SLEEP, ASSERT, CLEAN = 0x64e0f70, 0x64e11e8, 0x64e11f0, 0x64df4c0
LINE, EINTR, UNWIND = 0x64c3bc8, 0x459e70, 0x63f0a50
NUL, CSTR, DELETE, HEAP = 0x64c2fb8, 0x64e0a30, 0x5ca0ef0, 0x5c78ed0
PAD, TABLE = 0x64078f8, 0x63fe758
FINISH = (NAME, LIST, 0x64dfc28, FMT, 0x64df6e8, MSG)
PANIC = (EINTR, LINE, ASSERT, UNWIND, CLEAN)
BINDINGS = {
    COPY: (0x64e11f8, ERROR, BEGIN, END, SLEEP, TIMER, 0x64e11f8, ERROR) + FINISH + PANIC,
    REMOVE: (0x64df508, CSTR, NUL, DELETE, SHIM, HEAP, ERROR, BEGIN, END, SLEEP, TIMER,
             0x64df508, CSTR, NUL, DELETE, ERROR) + FINISH + (SLEEP, SHIM, TIMER, HEAP, ERROR) + PANIC,
    LIST: (0x46eadc, TABLE, 0x64dfa40, 0x46e84e),
    ITEM: (0x458ea8, 0x46e7c4, 0x450180, 0x459298, 0x459b50, 0x167c040, 0x46e7c5, PAD,
           0x450180, 0x459298, 0x459b50, 0x167c040, 0x167bc20, 0x167bc20, 0x167c360,
           0x167c360, 0x46e7c2, 0x46e84d),
    SHIM: (DELETE,),
}
GOT = {
    TIMER: ("duration_from_seconds", 0x15ed960), ASSERT: ("assert_failed", 0x5c754da),
    CLEAN: ("panic_in_cleanup", 0x1680cab), CSTR: ("from_bytes_with_nul", 0x167e030),
    0x64dfc28: ("Display$u20$for$u20$anyhow..Error", 0x1457050),
    0x64df6e8: ("format_inner", 0x141e3a0), 0x64e11f8: ("fs4copy", 0x5c9bd10),
    0x64dfa40: ("DebugList5entry", 0x167e150),
}
CALLS = {
    ERROR: "anyhow5error72", MSG: "anyhow..Error$GT$3msg", DELETE: "remove_dir_all_modern",
    HEAP: "run_with_cstr_allocating", UNWIND: "_Unwind_Resume",
    0x167c040: "float_to_decimal_common_shortest", 0x167bc20: "float_to_decimal_common_exact",
    0x167c360: "float_to_exponential_common_shortest",
}
DATA = {
    BEGIN: struct.pack("<3d", 0.001, 0.05, 1.0), FMT: STRINGS[FMT], EINTR: struct.pack("<I", 4),
    0x458ea8: b"Duration", 0x46e7c4: b"(", 0x46e7c5: b"(\n", 0x46e7c2: b",\n", 0x46e84d: b")",
    0x46eadc: b"[", 0x46e84e: b"]", 0x450180: struct.pack("<Q", (1 << 63)-1)*2,
    0x459298: struct.pack("<d", 1e16), 0x459b50: struct.pack("<d", 1e-4),
}


def sources(root):
    binary = root / "release/checkpoint-retries"
    deps = binary.parent / "deps"
    stem, = [p.name for p in deps.glob("checkpoint_retries-*") if p.samefile(binary)]
    linked = {n: int(length, 16) for _, length, t, n in
              (s.split() for s in subprocess.check_output(
                  ["nm", "-S", "--defined-only", binary], text=True).splitlines()
               if len(s.split()) == 4) if t in ("t", "T")}
    defs, funcs = {}, {}
    for file in sorted(deps.glob(stem+".*.o")):
        data = file.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for name, sec, pos in obj.labels:
            if sec and not name.startswith("."):
                defs.setdefault(name, []).append((obj, sec, pos))
        for key, (name, body, _) in obj.functions.items():
            if linked.get(name) == len(body):
                funcs.setdefault(name, []).append((obj, key, 0))

    def resolve(obj, ref):
        name, sec, pos = ref
        if sec:
            return obj, sec, pos
        pair, = defs[name]
        return pair

    def find(needle, size=None):
        pair, = [p for label, items in funcs.items() if needle in label
                 and size in (None, linked[label]) for p in items]
        return pair

    def child(pair, off):
        obj, sec, pos = pair
        ref, = [s for o, _, _, s in obj.edges(sec) if o == off+pos]
        return resolve(obj, ref)

    remove = find("11sleep_retry17", 1080)
    copy = find("11sleep_retry17", 654)
    seq = child(copy, 464)
    require(child(remove, 666) == seq, "shared slice formatter")
    candidates = {COPY: copy, REMOVE: remove, LIST: seq, SHIM: child(remove, 158),
                  0x15020f0: find("6ensure17"), 0x1505de0: find("9copy_file17")}
    # In the minimal configuration the list builder inlines and calls
    # the element formatter directly. The exercise build uses a vtable.
    seq_obj, key, _ = seq
    if len(seq_obj.functions[key][1]) == 514:
        item = child(seq, 94)
        require(all(child(seq, i) == item for i in (202, 400, 470)), "direct debug callbacks")
    else:
        item = child(child(seq, 71), 24)
    candidates[ITEM] = item
    for va, (obj, sec, pos) in candidates.items():
        label, body, _ = obj.functions[sec]
        require(pos == 0 and linked[label] == len(body), f"function extent {va:#x}")
    return candidates, resolve


def check_binding(im, rel, resolve, obj, edge, addr):
    off, kind, add, ref = edge
    label = ref[0]
    extra = dict(offset=off, symbol=label, address=addr)
    expected = 20 if addr == END else -5 if addr == 0x459b50 else -4
    require(add == expected, "relocation addend")
    if addr in GOT:
        name, dest = GOT[addr]
        require(kind == 9 and name in label and rel[addr] == dest, "slot")
        extra["destination"] = dest
    elif addr in (SLEEP, 0x64df508):
        require(kind == 9 and label == import_name(im, addr), "import")
    elif addr in CALLS:
        require(kind == 4 and CALLS[addr] in label, "direct")
        if addr == UNWIND:
            require(import_name(im, relative(im, addr, b"\xff\x25"), True) == label, "unwind")
    else:
        require(kind == 2, "data or function address")
        owner, sec, p = resolve(obj, ref)
        raw = owner.data[sec][p:]
        if addr in (NAME, LIST, SHIM):
            name = {NAME: "fmt..Display", LIST: "fmt..Debug", SHIM: "remove_dir_all_modern"}[addr]
            require(p == 0 and name in owner.functions[sec][0], "function")
        elif addr in (TABLE, PAD):
            methods = ([(ITEM, "fmt..Debug")] if addr == TABLE else
                       [(0x1686bd0, "write_str"), (0x1686b70, "write_char"), (0x168aa10, "write_fmt")])
            header = struct.pack("<3Q", 0, 8 if addr == TABLE else 24, 8)
            require(raw[:24] == header == at(im, addr, 24), "vtable")
            for i, (dest, token) in enumerate(methods):
                loc = 24+8*i
                (_, k, a, r), = [row for row in owner.edges(sec) if row[0] == p+loc]
                require((k, a) == (1, 0) and token in r[0] and rel[addr+loc] == dest, "method")
            extra["methods"] = methods
        elif addr in (LINE, NUL):
            require(raw[8:24] == at(im, addr+8, 16), "error metadata")
            (_, k, a, r), = [row for row in owner.edges(sec) if row[0] == p]
            data, key, start = resolve(owner, r)
            length = int.from_bytes(raw[8:16], "little")
            literal = data.data[key][start+a:start+a+length]
            require(k == 1 and literal == at(im, rel[addr], length), "error literal")
            if addr == LINE:
                require(im.location(addr, rel) == ("library/std/src/sys/thread/unix.rs", 581, 17),
                        "sleep assertion")
            else:
                require(literal == b"file name contained an unexpected NUL byte", "NUL")
            extra["text"] = literal.decode()
        else:
            base = BEGIN if addr == END else addr
            value = DATA[base]
            require(raw.startswith(value) and at(im, base, len(value)) == value, f"data {base:#x}")
    return extra


def compare_build(root, mode):
    im = load_image()
    rel = im.relative()
    validate(im)
    trace(im)
    require(relative(im, 0x1505ee6, b"\xe8") == COPY and
            at(im, 0x465a18, 33) == struct.pack("<3d", 1., 5., 30.)+b"copy_file", "copy delays")
    candidates, resolve = sources(root)
    expected = {COPY, REMOVE, SHIM, ITEM if mode == "minimal" else LIST}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    rows, allcode = [], bytearray()
    for va, (obj, key, _) in candidates.items():
        _, end = im.exact_fde(va)
        raw = at(im, va, end-va)
        insns = list(md.disasm(raw, va))
        require(sum(i.size for i in insns) == len(raw), "full decode")
        label, body, relocs = obj.functions[key]
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in relocs]
        result = compare(body, raw, masks) if len(body) == len(raw) else None
        require(bool(result and result["relocation_qualified"]) == (va in expected),
                f"reassess {va:#x}")
        bindings = []
        if va in expected:
            for edge, dest in zip(obj.edges(key), BINDINGS[va], strict=True):
                bindings.append(check_binding(im, rel, resolve, obj, edge, dest))
            require([b["offset"] for b in bindings] == [m["offset"] for m in masks], "mask fields")

            def qualified(data):
                # cmpltsd carries an immediate byte after its RIP operand.
                return (compare(body, data, masks)["relocation_qualified"] and
                        all(va+o+4+(a == -5)+signed(data, o) == addr
                            for (o, _, a), addr in zip(relocs, BINDINGS[va], strict=True)))

            require(qualified(raw), "operand destinations")
            for j in range(len(raw)):
                changed = bytearray(raw)
                changed[j] ^= 1
                require(not qualified(bytes(changed)), f"accepted byte {va+j:#x}")
        print(hex(va), len(raw), len(body),
              (result["raw_equal_bytes"], "raw equal, every byte tested") if bindings else "excluded")
        rows.append(dict(start=va, end=end, target_body_sha256=sha(raw), target_hex=raw.hex(),
                         instructions=len(insns), symbol=label, source_offset=len(allcode),
                         source_size=len(body), source_body_sha256=sha(body), relocations=masks,
                         comparison=result, bindings=bindings))
        allcode.extend(body)
    claimed = {ITEM} if mode == "minimal" else expected
    return dict(target_sha256=SHA256, configuration=mode, records=rows, windows=[
        dict(start=r["start"], end=r["end"]) for r in rows if r["start"] in claimed]), allcode.hex()+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("mode", choices=["minimal", "exercise"])
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(SHA256, "Capstone", cs.__version__, args.mode)
    report, code = compare_build(args.directory, args.mode)
    for ext, text in [(".json", json.dumps(report, indent=2, sort_keys=True)+"\n"), (".hex", code)]:
        path = HERE / (args.mode+ext)
        if args.write:
            path.write_text(text)
        require(path.read_text() == text, path.name)
