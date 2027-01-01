"""RE-001 #3929. Exchange record filter and its Vec::retain_mut specialization."""
import csv
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/"research/work-items"
sys.path[:0] = [str(ROOT/"tools"), str(ITEMS/"RE-002-node115-json-l1map-pair-seq")]
from byte_progress import compare
from compare import Target, SHA, require
import unwind_compare_115 as u

WINDOW_PREFIX = "node115-spot-record-filter-"
ROOT_VA, LOOP, SLOT = 0x44da740, 0x3d97650, 0x64e7ad0
PARENTS = [(0x2c22790, 0x2c2441a, 0x4b8, 0x241b0a0, 0x23ddcc0),
           (0x55556a0, 0x5557168, 0x468, 0x593d760, 0x58ec480),
           (0x55581e0, 0x5559ca8, 0x468, 0x593d760, 0x58ec480)]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sha(b):
    return sha256(b).hexdigest()


def dest(raw, va, q):
    return va+q+4+struct.unpack_from("<i", raw, q)[0]


def parents(t):
    require(t.rela[SLOT] == (8, 0, ROOT_VA), "RELATIVE")
    result = []
    for a, site, stack, clear, book in PARENTS:
        raw = t.read(a, t.fde[a]-a)
        ins = list(MD.disasm_lite(raw, a))
        i, = [i for i, r in enumerate(ins) if r[0] == site]
        require(raw[site-a:site-a+2] == bytes.fromhex("ff15") and
                dest(raw, a, site-a+2) == SLOT, "indirect call")
        lea = ("lea", f"rdi, [rsp + {stack:#x}]")
        require(ins[i-8][2:] == ("xor", "edx, edx") and ins[i-5][2:] == ("setne", "dl")
                and ins[i-4][2:] == lea and ins[i-2][3].startswith("rsi, qword ptr [rsp")
                and ins[i-1][3].startswith("xmm0, xmmword ptr [rsp"), "arguments")
        j, = [k for k in range(i-18, i) if ins[k][2:] == ("call", hex(clear))]
        require(ins[j-1][2:] == lea and ins[i+7][2:] == ("call", hex(book))
                and ins[i+5][3] == ins[i-2][3], "alternate path and same key")
        sibling = t.read(clear, t.fde[clear]-clear)
        require(len(sibling) == 119 and sibling[19:27] == bytes.fromhex("48c7401000000000") and
                all(sibling[pos:pos+4] == struct.pack("<I", 712) for pos in (41, 88)), "clear stride")
        locations = {}
        for pc, size, op, args in ins:
            if op != "lea" or "rip + " not in args:
                continue
            ref = dest(raw, a, pc-a+size-4)
            if ref in (0x6437540, 0x64b6660, 0x64768d8):
                locations[hex(pc)] = t.location(ref)
        require({tuple(v) for v in locations.values()} == {("l1/src/books.rs", 19, 47),
                ("l1/src/spot_meta.rs", 119, 33)}, "locations")
        print(hex(a), hex(site), "stack", hex(stack), "clear", hex(clear), "book", hex(book))
        result.append(dict(start=a, end=t.fde[a], site=site, clear=clear, stack=stack, book=book,
                           locations=locations, context_start=ins[j-1][0],
                           context=raw[ins[j-1][0]-a:ins[i+8][0]-a].hex(), clear_hex=sibling.hex()))
    return result


def units(one, two):
    out = {}
    for path in sorted(one.glob("filter.filter.*.rcgu.o")):
        other = two/path.name
        data = path.read_bytes()
        require(not path.samefile(other) and data == other.read_bytes(), "duplicate unit")
        o = u.Object(data)
        for names, sc, off, n in o.functions():
            for name in names:
                if "6update" in name or "13drop_in_place" in name and "6filter3RowE" in name:
                    require(off == 0 and n == len(o.section(sc)) and name not in out, "STT_FUNC")
                    out[name] = o, sc, n
    return out


def sequence(code):
    decoded = list(MD.disasm_lite(code, 0))
    require(sum(n for _, n, _, _ in decoded) == len(code), "decode")
    keep = [(v, n, op, args) for v, n, op, args in decoded
            if "nop" not in op and (op, args) != ("xchg", "ax, ax")]
    offsets = [v for v, *_ in keep]
    rows = []
    for v, n, op, args in keep:
        if op.startswith("j"):
            args = offsets.index(int(args, 16))
        if op == "call":
            args = "indirect" if "ptr" in args else "direct"
        rows.append((op, args))
    return keep, rows


def inspect_loop(t, im, funcs, name):
    require("5alloc3vec" in name and "10retain_mut" in name, "retain_mut")
    o, sc, n = funcs[name]
    code, fields = o.body(sc, 0, n)
    raw = t.read(LOOP, t.fde[LOOP]-LOOP)
    s, left = sequence(code)
    d, right = sequence(raw)
    require(n == len(raw) == 572 and len(left) == len(right) == 136, "loop extent")
    diffs = [(i, x, y) for i, (x, y) in enumerate(zip(left, right)) if x != y]
    require([i for i, _, _ in diffs] == [34, 35, 72, 73], "loop differences")
    for pos, reg in [(34, "rcx"), (72, "rax")]:
        require(left[pos-2] == right[pos-2] == ("cmp", reg+", 2") and left[pos-1][0] == "je"
                and left[pos] == ("test", reg+", "+reg) and right[pos] == ("cmp", reg+", 1")
                and left[pos+1] == ("je", right[pos+1][1]) and right[pos+1][0] == "jne", "branch")
    calls = []
    for (q, width), i, dest_va in zip(fields, [59, 99, 107, 130, 135],
                                      [0x3d84b60, 0x64df508, 0x3d84b60, 0x64df568, 0x63f0a50], strict=True):
        kind, index, add = o.relocations(sc)[q]
        sym = o.symbol(index)
        tq = d[i][0]+d[i][1]-4
        require(s[i][2] == "call" and q == s[i][0]+s[i][1]-4 and width == 4 and add == -4
                and dest(raw, LOOP, tq) == dest_va, "loop field")
        if kind == 9:
            ty, ix, a = t.rela[dest_va]
            require(ty == 6 and not a and t.dyn(ix) == sym and sym in ("memcpy", "memmove"), "copy")
        else:
            require(kind == 4, "PLT32")
            if dest_va == 0x3d84b60:
                require("13drop_in_place" in sym and sym in funcs and t.fde[dest_va]-dest_va == 1045, "drop")
                print("row destructor", funcs[sym][2], "vs", 1045)
            else:
                require(sym == "_Unwind_Resume", "resume")
        calls.append(dict(symbol=sym, source_offset=q, target_offset=tq, kind=kind, destination=hex(dest_va)))
    why = u.cause(o.frame(sc, 0), im.frame(LOOP))
    require(why == "call-site-ranges" and not u.same_code(code, fields, raw), "helper negative control")
    print(hex(LOOP), n, "UNMATCHED", why, diffs)
    return dict(start=LOOP, end=LOOP+n, symbol=name, source_hex=code.hex(), target_hex=raw.hex(),
                calls=calls, differences=diffs, unwind=why)


def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/" + HERE.name + "/"
    ev, src = prefix+"census.json", prefix+"bodies.bin"
    r, = records
    require(r["start"] == ROOT_VA and r["end"] == ROOT_VA+64 and r["comparison"]["relocation_qualified"],
            "exchange record filter")
    if not r["target_body_sha256"]: raise ValueError("empty target body sha")
    w = dict(id=WINDOW_PREFIX+"44da740", component="exchange", target="node115", start=ROOT_VA, end=ROOT_VA+64,
             label="Paired spot record filter capture (0x44da740), retain_mut loop differs",
             target_body_sha256=r["target_body_sha256"], evidence=ev,
             source=dict(path=src, encoding="binary", offset=0, length=64, body_sha256=bodies_sha),
             source_kind="rustc 1.95.0 ThinLTO exchange record filter with representative row layout",
             boundary_basis="Complete FDE and compiler STT_FUNC with equal CFI, three callers via 0x64e7ad0",
             relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={ev: census_sha, src: bodies_sha})


def main(first, second, write):
    t = Target()
    im = u.Image(t.b, u.TARGET_NAMES)
    print("RE-001 #3929 node115", SHA)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {a: (b, n, loc, owner) for a, b, n, loc, _, owner in csv.reader(f, delimiter="\t")}
    require(ledger[hex(ROOT_VA)] == ("0x44da780", "64", "", "") and
            ledger[hex(LOOP)] == ("0x3d9788c", "572", "0x30a4f8", ""), "S3")
    callers = parents(t)
    funcs = units(first, second)
    name, = (s for s in funcs if s.endswith("6filter6update"))
    o, sc, n = funcs[name]
    code, fields = o.body(sc, 0, n)
    raw = t.read(ROOT_VA, n)
    require(n == 64 and t.fde[ROOT_VA] == ROOT_VA+n and fields == ((55, 4),), "extent")
    k, idx, add = o.relocations(sc)[55]
    require((k, add) == (4, -4) and code[54:59] == b"\xe8"+bytes(4) and dest(raw, ROOT_VA, 55) == LOOP, "call")
    nested = inspect_loop(t, im, funcs, o.symbol(idx))
    frame = im.frame(ROOT_VA)
    require(u.cause(o.frame(sc, 0), frame) == "equal" and frame["lsda"] is None, "frame")
    masks = [dict(offset=55, kind=k, width=4, addend=add)]
    stats = compare(code, raw, masks)
    require(stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 60, "stable")
    require(not compare(code, t.read(ROOT_VA+1, n), masks)["relocation_qualified"], "shifted start")
    for i in range(n):
        bad = bytearray(raw)
        bad[i] ^= 1
        accepted = compare(code, bad, masks)["relocation_qualified"]
        if 55 <= i < 59:
            require(accepted and dest(bad, ROOT_VA, 55) != LOOP, "redirect")
        else:
            require(not accepted, "opcode")
    print(hex(ROOT_VA), n, stats["raw_equal_bytes"], "raw", 60, "stable, 64 mutations and shift rejected")
    record = dict(source_offset=0, start=ROOT_VA, end=ROOT_VA+n, symbol=name, object_sha256=sha(o.data), source_body_sha256=sha(code),
                  target_body_sha256=sha(raw), target_hex=raw.hex(), relocations=masks, comparison=stats,
                  cfa=frame["cfa"].hex(), cie=frame["cie"].hex(), slot=hex(SLOT), callers=callers)
    doc = dict(target_sha256=SHA, records=[record], unmatched=nested)
    for path, data in [(HERE/"bodies.bin", code), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
        print(sha(data), path.name)


if __name__ == "__main__":
    require(sys.argv[3:] in ([], ["--write"]), "usage: census.py FIRST SECOND [--write]")
    main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:] == ["--write"])
