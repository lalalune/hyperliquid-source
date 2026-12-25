"""RE-010 #3920. Trace Hip3Schema's invalid-type formatter in the joint link."""
import io
import json
from pathlib import Path
import runpy
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
J = runpy.run_path("research/work-items/RE-010-dex-hip3-joint/verify.py")
from tree import ELFFile, read, require, digest, bp, unwind, relas, eh_frame_records, literal

resolve = J["resolve"]
flip = J["HIGH"]["flipped"]
prior = json.loads((J["ITEMS"]/"RE-010-dex-hip3-first/records.json").read_text())
unexpected = prior["0x48398b0"]["records"]["0x5c4f380"]
SITES = {
    0x141e3a0: {222: 0x64df480, 241: 0x64df498, 272: 0x63f3d50, 288: 0x64df6f0,
                330: 0x456d84, 337: 0x63f3ca0, 344: 0x63f3d80, 359: 0x64df6a0,
                372: 0x64df498, 396: 0x64df4a0, 404: 0x63f0a50},
    0x141c960: {16: 0x64df4a0}, 0x141e8f0: {49: 0x64df508, 84: 0x141c980},
    0x141e7e0: {107: 0x141c980}, 0x141ed80: {9: 0x63f3d50, 15: 0x64df6f0},
    0x141e7c0: {14: 0x456dda}, 0x141c980: {62: 0x141e0e0, 96: 0x64df498, 110: 0x64df498},
    0x141e0e0: {40: 0x64df588, 71: 0x64df480}, 0x1680500: {},
    0x141e264: {11: 0x64df6b0, 17: 0x64df490}, 0x141e251: {15: 0x64df6a8},
    0x141e280: {7: 0x456d73, 14: 0x63f3cf0, 25: 0x64df6b8}, 0x5c827a0: {15: 0x64ec700},
    0x5c4f380: {int(i): v for i, v in unexpected["sites"].items()},
    0x1689420: {20: 0x46ea12, 255: 0x64dfa00},
    0x167e9d0: {138: 0x1686260, 235: 0x64e1ee0, 290: 0x455d90, 316: 0x455ff0,
                893: 0x46d76c, 981: 0x1686260, 1144: 0x1686260},
    0x1686260: {}, 0x1681020: {108: 0x455d90, 116: 0x455ff0, 246: 0x455d90,
                              254: 0x455ff0, 594: 0x451220},
}
TABLES = {0x63f3d50: {0: 0x141c960, 24: 0x141e8f0, 32: 0x141e7e0, 40: 0x141ed80},
          0x63f3ca0: {24: 0x141e7c0}}
GOT = {
    **J["DROP"]["GOT"], 0x64df6b0: (0x141e280, "capacity_overflow"),
    0x64df588: (0x635a7a0, "_rjem_realloc"), 0x64df6f0: (0x1680500, "3fmt5write"),
    0x64df6a0: (0x1680c30, "unwrap_failed"), 0x64df6b8: (0x1680e80, "panic_fmt"),
    0x64ec700: (0x5c9af00, "rust_oom"), 0x64df6a8: (0x5c827a0, "___rust_alloc_error_handler"),
    0x64e0418: (0x16896b0, "Display"), 0x64dfee8: (0x168a370, "Display"),
    0x64e0bc8: (0x1689590, "impx"), 0x64ec4e8: (0x5c4f650, "WithDecimalPoint"),
    0x64e0a98: (0x1689420, "impy"), 0x64dfa00: (0x167e9d0, "pad_integral"),
    0x64e1ee0: (0x1681020, "do_count_chars"),
}
SLICES = {0x436ea5: 14, 0x431ecc: 16, 0x430e03: 21, 0x44c06b: 14, 0x43e4a7: 10,
          0x455d90: 16, 0x455ff0: 16, 0x451220: 16}


def jump_table(o, s, g, node, link, a, d, va, pc):
    count = 18 if a == 0x945134 else 4
    require(g.data() == bytes(4*count), "empty switch")
    offsets = []
    for i, k, add, name, _ in relas(o, g):
        require((i, k, name) == (4*len(offsets), 2, s.name) and
                0 <= add-i < s.data_size, "switch RELA")
        offsets.append(add-i)
    require(len(offsets) == count, "case count")
    for elf, base, start in ((node, a, va), (link, d, pc)):
        raw = read(elf, base, 4*count, ".rodata")
        require(raw == struct.pack(f"<{count}i", *(start+x-base for x in offsets)), "switch")
    if count == 18:
        require(va+offsets[1] == 0x5c4f537 and offsets[0] != offsets[1], "unsigned arm")
    return [hex(va+x) for x in offsets]


def methods(o, g, node, link, a, d, rel, local, symbol):
    entries = TABLES[a]
    n = g.data_size
    raw = g.data()
    require(raw == read(node, a, n, ".data.rel.ro") ==
            read(link, d, n, ".data.rel.ro"), "vtable bytes")
    for base, pointers in ((a, rel), (d, local)):
        require({i for i in range(n) if base+i in pointers} == entries.keys(), "slots")
    selected = []
    for i, kind, add, name, _ in relas(o, g):
        v = entries[i]
        dst = local[d+i]
        require(kind == 1 and add == 0 and rel[a+i] == v and
                symbol(dst, name.removeprefix(".text.")), "method")
        selected.append((v, dst))
    require(len(selected) == len(set(selected)) == len(entries), "method count")
    return selected


def dispatch(node, frames):
    # These instruction boundaries describe the indirect calls, beyond the RELA fields.
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    sites = {
        0x141e3a0: {0xcb: "add r12, r12", 0xdc: "call qword ptr [rip + 0x50c0ffe]"},
        0x141e8f0: {0x18: "sub rax, r15", 0x1b: "cmp rdx, rax", 0x1e: "ja 0x141e937",
                    0x53: "call 0x141c980"},
        0x141c980: {0xb: "add rsi, rdx", 0x16: "lea rcx, [rax + rax]",
                    0x1d: "cmova rcx, rsi", 0x3d: "call 0x141e0e0"},
        0x141e0e0: {0x1b: "test rsi, rsi", 0x26: "call qword ptr [rip + 0x50c147c]"},
        0x1680500: {0x34: "mov rcx, qword ptr [rsi + 0x18]",
                    0x38: "mov qword ptr [rbp - 0x58], rcx",
                    0x75: "call qword ptr [rbp - 0x58]", 0xc4: "call qword ptr [rbp - 0x58]",
                    0x166: "call qword ptr [rbx + rax + 8]",
                    0x18e: "mov rax, qword ptr [rsi + 0x18]", 0x1a9: "jmp rax"},
        0x57a6f70: {7: "mov rcx, qword ptr [rcx + 0x18]", 14: "jmp rcx"},
        0x5616770: {7: "mov rax, qword ptr [rax + 0x18]", 23: "jmp rax"},
        0x167e9d0: {0x9a: "mov rax, qword ptr [r15 + 0x18]", 0xb6: "jmp rax"},
    }
    result = {}
    for va, checks in sites.items():
        text = read(node, va, frames[va]["end"]-va, ".text")
        ins = {i.address-va: i for i in md.disasm(text, va)}
        for off, expected in checks.items():
            i = ins[off]
            require(i.mnemonic+" "+i.op_str == expected, "dispatch")
            result[hex(i.address)] = [i.bytes.hex(), expected]
    return result


def growth(node, frames, rel):
    # The Limits visitors stop before the boxed seed. Check their independent
    # entrances to the same formatter without adding them to the joint build.
    for parent, first in (("0x1865570", 0x2bc2e40), ("0x48398b0", 0x549dea0)):
        earlier = prior[parent]["records"]

        def body(va):
            r = earlier[hex(va)]
            buf = read(node, va, frames[va]["end"]-va, ".text")
            require(frames[va] == r["frame"] and digest(buf) == r["target"], "Limits body")
            return buf

        arg = body(first)
        method = rel[resolve(arg, first, 39)+24]
        custom = resolve(arg, first, 105)
        display = resolve(arg, first, 83)
        require(body(display) == read(node, 0x57a6f70, 16, ".text") and
                resolve(arg, first, 61) == 0x64dfed0 and resolve(arg, first, 95) == 0x44f07a and
                resolve(body(custom), custom, 31) == 0x64df6e8 and
                resolve(body(method), method, 14) == 0x7d06ce, "Limits callback edges")
        require(body(method)[:14] == read(node, 0x5616770, 14, ".text") and
                body(method)[18:] == read(node, 0x5616770+18, 7, ".text"), "Expected writer")
    outer = read(node, 0x44f07a, 30, ".rodata")
    inner = read(node, 0x44c06b, 14, ".rodata")
    require(outer == b"\x0einvalid type: \xc0\x0b, expected \xc0\0" and
            inner == b"\x09integer `\xc0\x01`\0", "short literals and default argument markers")
    capacity = 2*(outer[0]+outer[16])
    pairs = read(node, 0x46ea12, 200, ".rodata")
    require(pairs == "".join(f"{x:02}" for x in range(100)).encode(), "pair digits")
    groups = {}
    for expected, address in (("Hip3Schema", 0x7d06df), ("Hip3Limits", 0x7d06ce)):
        last = read(node, address, 17, ".rodata")
        require(last == b"struct "+expected.encode(), "type")
        for x in range(256):
            h, r = divmod(x, 100)
            digits = (pairs[2*h+1:2*h+2] if h else b"")+pairs[2*r+(x < 10):2*r+2]
            require(digits == str(x).encode(), "decimal")
            chunks = [outer[1:15], inner[1:10], digits, inner[12:13], outer[17:28], last]
            prefix = sum(map(len, chunks[:-1]))
            size = prefix+len(last)
            require(prefix <= capacity < size, "only last write grows")
            new = max(8, 2*capacity, size)
            row = [prefix, capacity-prefix, size, new]
            require(groups.setdefault(str(len(digits)), row) == row, "digit class")
    require(groups == {"1": [36, 14, 53, 100], "2": [37, 13, 54, 100],
                       "3": [38, 12, 55, 100]}, "growth boundary")
    print("capacity", capacity, "before last, spare, final, grown", groups)
    return groups


def check(dest):
    # Rebuild both drivers and require the prior graph, including seed and Expected.
    report = J["collect"](dest)
    require(report == json.loads((J["HERE"]/"records.json").read_text()), "joint link")
    raw = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == J["HIGH"]["SHA"] == prior["target_sha256"], "node #115")
    frames = {f["start"]: f for f in eh_frame_records(raw)[1]}
    out = dest/"joint-5"
    node = ELFFile(io.BytesIO(raw))
    link = ELFFile(io.BytesIO((out/"hip3_drop").read_bytes()))
    rel, local = map(J["relative"], (node, link))
    syms = list(J["functions"](link))
    defs = J["objects"](out)

    def symbol(pc, name=None):
        hits = [y for y in syms if y["st_value"] == pc and y["st_size"] and
                (name is None or y.name == name)]
        if len(hits) == 2 and all(any(tag in y.name for y in hits) for tag in ("3impy", "3impj")):
            hits = [y for y in hits if "3impy" in y.name]
        require(len(hits) == 1, "symbol placement")
        y, = hits
        return y

    def follow(y, i):
        return resolve(read(link, y["st_value"], y["st_size"], ".text"), y["st_value"], i)

    seed, = [y for y in syms if all(n in y.name for n in
             ("next_element_seed", "Copied", "10Hip3Schema", "3Box"))]
    byte = symbol(follow(seed, 91))
    err = symbol(follow(byte, 105))
    root = local[follow(err, 31)]
    callback = local[follow(byte, 61)]
    require(rel[0x64df6e8] == 0x141e3a0 and "format_inner" in symbol(root).name and
            rel[0x64dfed0] == 0x5c4f380 and "Unexpected" in symbol(callback).name, "entry")
    # A second valid GOT slot also fits the field mask. The linked destination must agree.
    entry = read(link, err["st_value"], err["st_size"], ".text")
    altered = bytearray(entry)
    struct.pack_into("<i", altered, 31, follow(err, 50)-err["st_value"]-35)
    (obj, section, _), = [x for x in defs[err.name] if x[0].placements.get(x[1].name)
                          == (err["st_value"], len(entry))]
    mask = [r for r, _ in J["HIGH"]["fields"](obj, section)]
    require(bp.compare(section.data(), altered, mask)["relocation_qualified"] and
            local[resolve(altered, err["st_value"], 31)] != root, "entry redirect")
    print("error +31 redirected to +50 slot passes masking and fails root placement")
    pending = [(0x141e3a0, root), (0x5c4f380, callback)]
    pcs, records, data = {}, {}, {}
    totals = [0]*4
    while pending:
        va, pc = pending.pop()
        if va in pcs:
            require(pcs[va] == pc, "shared callee")
            continue
        pcs[va] = pc
        y = symbol(pc)
        if va == 0x1689420:
            aliases = [x for x in syms if x["st_value"] == pc and x["st_size"] == 266]
            require(len(aliases) == 2 and "3impy" in y.name and
                    any("3impj" in x.name for x in aliases), "integer alias")
        (o, s, z), = [x for x in defs[y.name] if x[0].placements.get(x[1].name) == (pc, y["st_size"])]
        fr = frames[va]
        n = fr["end"]-va
        b = s.data()
        require(n == len(b) == z["st_size"] == y["st_size"] and z["st_value"] == 0 and
                z["st_info"]["type"] == "STT_FUNC", "extent")
        t, f = read(node, va, n, ".text"), read(link, pc, n, ".text")
        fields = list(J["HIGH"]["fields"](o, s))
        rows = [r for r, _ in fields]
        cmp = bp.compare(b, t, rows)
        require(cmp["relocation_qualified"] and bp.compare(b, f, rows)["relocation_qualified"], "body")
        require(not bp.compare(b, flip(t, 0), rows)["relocation_qualified"], "opcode")
        expected = SITES[va].copy()
        edges = []
        for j, (r, g) in enumerate(fields):
            i, k, name = r["offset"], r["kind"], r["symbol"]
            a, d = resolve(t, va, i), resolve(f, pc, i)
            start = r["symbol_offset"]
            require(r["addend"] == -4 and b[i:i+4] == bytes(4) and a == expected.pop(i)
                    and (not start or a in SLICES), "site")
            require(not bp.compare(b, t, rows[:j]+rows[j+1:])["relocation_qualified"], "omission")
            require(bp.compare(b, flip(f, i), rows)["relocation_qualified"] and
                    resolve(flip(f, i), pc, i) != d, "redirect")
            role = "data"
            if a in GOT:
                v, role = GOT[a]
                require(k == 9 and rel[a] == v and role in name and symbol(local[d], name), "GOT")
                if v in SITES:
                    pending.append((v, local[d]))
            elif a in SITES or a == 0x5c4f100:
                role = name.removeprefix(".text.unlikely.").removeprefix(".text.")
                require(k == (2 if a == 0x5c4f100 else 4) and symbol(d, role), "function")
                if a in SITES:
                    pending.append((a, d))
                else:
                    require("Debug" in role, "non-unsigned arm")
                role = J["DROP"]["canonical"](role)
            elif a in (0x64df508, 0x63f0a50):
                role = name
                for elf, p in ((node, a), (link, d)):
                    imp = J["imports"](elf)
                    if k == 9:
                        require(imp[p, 6] == name == "memcpy", "import")
                    else:
                        plt = read(elf, p, 6, ".plt")
                        require(k == 4 and plt[:2] == b"\xff\x25" and
                                imp[resolve(plt, p, 2), 7] == name == "_Unwind_Resume", "PLT")
            else:
                require(k == 2, "data field")
                if a in TABLES:
                    pending.extend(methods(o, g, node, link, a, d, rel, local, symbol))
                    if va == 0x141e3a0:
                        # Swap actual RELATIVE addends, leaving both text and table bytes intact.
                        bad = local.copy()
                        if a == 0x63f3d50:
                            bad[d+24], bad[d+32] = bad[d+32], bad[d+24]
                        else:
                            bad[d+24] = root
                        try:
                            methods(o, g, node, link, a, d, rel, bad, symbol)
                        except ValueError as exc:
                            require(str(exc) == "symbol placement", "wrong failure")
                            print(hex(a), "rejected method redirect")
                        else:
                            raise ValueError("redirect accepted")
                    value = [g.data().hex(), {str(i): hex(v) for i, v in TABLES[a].items()}]
                elif a in (0x63f3cf0, 0x63f3d80):
                    value = literal(o, g, node, a, rel)
                    path = value[0].encode()
                    require(read(link, d, 24, ".data.rel.ro") == g.data() and
                            read(link, local[d], len(path), ".rodata") == path, "Location")
                elif a in (0x945134, 0x46d76c):
                    value = jump_table(o, s, g, node, link, a, d, va, pc)
                else:
                    size = SLICES.get(a, g.data_size)
                    buf = g.data()[start:start+size]
                    require(len(buf) == size and read(node, a, size, ".rodata") == buf ==
                            read(link, d, size, ".rodata"), ("literal", hex(a)))
                    value = buf.hex()
                require(data.setdefault(hex(a), value) == value, "shared data")
            edges.append([i, k, hex(a), start, role, hex(rel[a]) if a in GOT else None])
        require(not expected, "fields")
        records[hex(va)] = dict(frame=fr, source=digest(b), target=digest(t), edges=edges,
                                symbol=J["DROP"]["canonical"](y.name), comparison=cmp,
                                unwind=unwind(node, fr, y.name, o, s))
        counts = [cmp["raw_equal_bytes"], n, cmp["non_relocation_bytes"], len(rows)]
        totals = [a+b for a, b in zip(totals, counts)]
        print(hex(va), *counts)
    require(pcs.keys() == SITES.keys() and len(set(pcs.values())) == len(pcs), "traversal")
    require(not records.keys() & report["functions"].keys(), "repeated joint VA")
    require(totals == [5129, 5397, 5109, 72], "formatter totals")
    print("additional raw, total, fixed, fields", totals)
    return dict(target_sha256=digest(raw), functions=records, data=data, totals=totals,
                dispatch=dispatch(node, frames), growth=growth(node, frames, rel))


if __name__ == "__main__":
    dest = Path(sys.argv[1]).resolve()
    if "--build" in sys.argv:
        J["BOX"]["build"](dest)
    result = json.dumps(check(dest), sort_keys=True, separators=(",", ":"))+"\n"
    if "--write" in sys.argv:
        (HERE/"records.json").write_text(result)
    else:
        require(result == (HERE/"records.json").read_text(), "report")
