"""RE-010 #3925. Resolve the two deposit calls through the same linked ELF."""
import difflib
import io
import json
from pathlib import Path
from unittest.mock import patch
import re
import struct
import sys

sys.path.insert(0, "research/work-items/RE-010-i3925-vaults-deposit-snapshot")
from caller import (DIS, ELFFile, GOT, Image, ROLES, ROOT, body, c, decode, destination,
                    digest, pc_rela, reject, relocs, require, size, v, validate)

AMOUNT, HASH, WRITE = 0x44a9430, 0x4717440, 0x45927a0
GET = (0x4716be0, 0x4716cc0)
FIND = (0x3ee6740, 0x3ee69c0)
SEARCH = (0x45584b0, 0x455b7b0)
DEFAULT = (0x44e9f40, 0x3d25c00)
TABLES = {0x648c498: (0x44dd1b0, 0x44db370), 0x6476b20: (0x3ced300, 0x3c4c590)}
CELLS = {0x64fda80: (120, DEFAULT[0]), 0x64fd958: (80, DEFAULT[1])}
SHIMS = [t for pair in TABLES.values() for t in pair]
# Each drift loop calls its own quicksort, which calls that loop back.
SORTS = (
    (0x64e92d8, 0x36f5260, 0x3e50b90, 0x64e9eb8, 0x42bb970),
    (0x64e56e8, 0x37022f0, 0x3ead4c0, 0x64ea540, 0x4285350),
)
DRIFT = {0x3e50b90: "5drift4sort", 0x3ead4c0: "5drift4sort"}
QUICK = {
    0x42bb970: "9quicksort9quicksort", 0x4285350: "9quicksort9quicksort",
    0x4359150: "11median3_rec", 0x4390c40: "31small_sort_general_with_scratch",
}
SLOTS = {
    0x64e9eb8: (0x42bb970, "9quicksort9quicksort"),
    0x64ea540: (0x4285350, "9quicksort9quicksort"),
    0x64dfb58: (0x1686060, "panic_on_ord_violation"),
    0x64df6b8: (0x1680e80, "panic_fmt"),
    0x64eabf8: (0x455e070, "4grow"), 0x64eae90: (0x45614a0, "4grow"),
    0x64e67d0: (0x43bbe20, "grow_one"), 0x64e66c8: (0x43bc2f0, "grow_one"),
    0x64df570: (0x16817e0, "slice_index_fail"), 0x64df770: (0x1680bd0, "expect_failed"),
    0x64df480: (0x6355830, "_rjem_malloc"), 0x64df490: (0x141e251, "handle_alloc_error"),
    0x64df580: (0x635a790, "_rjem_rallocx"), 0x64df590: (0x63577f0, "_rjem_mallocx"),
    0x64e56e8: (0x37022f0, "driftsort_main"), 0x64df730: (0x1680e60, "panicking5panic"),
    0x64e92d8: (0x36f5260, "driftsort_main"), 0x64df588: (0x635a7a0, "_rjem_realloc"),
    0x64df498: (0x141e264, "handle_error"),
    **GOT, 0x64df520: (0x1681da0, "panic_const_add_overflow"),
    0x64df620: (0x1680cbf, "panic_bounds_check"), 0x64dffd0: (0x5c9d1a0, "panic_poisoned"),
    0x64e6d20: (0x3beb980, "6totals"), 0x64e6498: (0x369a210, "Holdings2of"),
    0x64df9f0: (0x5c87d50, "Once4call"),
}
EXTERNAL = {0x64df508: "memcpy", 0x64df568: "memmove", 0x64dfb50: "memcmp"}
MAP = {
    0x3bcc440: "9from_iter", 0x3d99730: "dedup_by", 0x4563a70: "shrink_to",
    0x4521cc0: "4drop", 0x436e0a0: "insertion_sort_shift_left",
    0x3cd3dd0: "5entry", 0x3cd3550: "5entry",
    0x44e42a0: "drop_in_place", 0x44e46e0: "drop_in_place",
}
ACCESS = {
    0x3f170d0: (0x3710a80, 0x4546c80),
    0x3f19c20: (0x370bff0, 0x454e1d0),
}
TREE = {
    0x3710a80: "12insert_entry", 0x370bff0: "12insert_entry",
    0x34da2f0: "16insert_recursing", 0x34e2b60: "16insert_recursing",
    0x3883480: "BTreeMap", 0x3d79150: "SpecFromIter", 0x358b000: "9bulk_push",
    0x43bd910: "do_reserve_and_handle", 0x43bd550: "finish_grow",
}
RING = {
    0x4546c80: "insert_mut", 0x454e1d0: "insert_mut",
    0x4571a10: "wrap_copy", 0x4571f10: "wrap_copy",
    0x455e070: "4grow", 0x45614a0: "4grow",
    0x3905690: "dying_next", 0x37c2a90: "tree_next",
    0x43bbe20: "8grow_one", 0x43bc2f0: "8grow_one",
}
LITERALS = {
    0x7c95f1: b"mid > len",
    0x7d3dad: b"index out of bounds",
    0x7c624d: b"Out of bounds access",
    0x797e1d: b"assertion failed: edge.height == self.node.height - 1",
    0x797df5: b"assertion failed: src.len() == dst.len()",
    0x797d67: b"assertion failed: edge.height == self.height - 1",
    0x4585c0: b"assertion failed: idx < CAPACITY",
    0x797cfc: b"assertion failed: len > 0",
    0x797ed4: b"assertion failed: old_left_len >= count",
}
OTHER = {
    0x4546c80: "insert_mut", 0x454e1d0: "insert_mut",
    0x3694920: "holding_value", 0x3dda220: "SpecFromIter", 0x3883480: "BTreeMap",
    0x3dd65d0: "SpecFromIter", 0x3dd3680: "SpecFromIter", 0x3905690: "dying_next",
    0x3913600: "dying_next", 0x45525a0: "binary_search_by", 0x45578e0: "binary_search_by",
    0x388fe80: "BTreeMap", 0x388af80: "BTreeMap",
}
EXPECTED = {
    **MAP, **TREE, **DRIFT, **QUICK, **OTHER,
    **{t: "driftsort_main" for _, t, *_ in SORTS},
    AMOUNT: "12vault_amount", HASH: "4hash", WRITE: "Hasher5write",
    **dict.fromkeys(GET, "3get"), **dict.fromkeys(FIND, "4find"),
    **dict.fromkeys(SEARCH, "binary_search_by"), DEFAULT[0]: "perp_default",
    DEFAULT[1]: "spot_default", **dict.fromkeys(SHIMS[::2], "vtable.shim"),
    **dict.fromkeys(SHIMS[1::2], "call_once_force"),
}


def refs(im, start):
    data = body(im, start)
    offsets = []
    for ins in DIS.disasm(data, 0):
        tail = ins.bytes[0] == 0xe9 and not 0 <= int(ins.op_str, 16) < len(data)
        if "rip" in ins.op_str or ins.bytes[0] == 0xe8 or tail:
            offsets.append(ins.address + ins.size - 4)
    return offsets


def location(im, addr):
    path = v.meaning(im.data, im.sections, im.dynamic, None, 2, addr)
    return re.sub(r"^.*?/(?:indexmap(?:-2.10.0)?|hashbrown-0.15.2)/src/", "src/", path)


def binding(im, addr):
    return int(im.dynamic[addr], 16)


def table(im, addr, cell):
    n = cell if cell else 24
    raw = im.read(addr, n+8 if cell else n)
    if cell:
        require(raw == bytes(n)+struct.pack("<Q", 3), "lazy data and state")
        offsets = [0]
    else:
        require(raw == struct.pack("<QQQ", 0, 8, 8), "closure layout")
        offsets = [24, 32]
    actual = [i for i in range(0, n+8 if cell else 40, 8) if addr+i in im.dynamic]
    require(actual == offsets, "unexpected pointer")
    return dict(va=addr, header=raw.hex(), functions=[binding(im, addr+o) for o in offsets])


def verify_table(im, src, n, targets):
    entry = table(im, src, n)
    for t, p in zip(targets, entry["functions"], strict=True):
        require(p in im.frames and p in im.symbols and EXPECTED[t] in im.symbols[p][0], "table role")
    return entry


def compare(node, data, ring=False, control=False, drivers=None, niche=None, fused=False, access=False):
    probe = Image(data, False)
    node_elf = ELFFile(io.BytesIO(node.data))
    elf = ELFFile(io.BytesIO(data))
    text, syms = relocs(elf, "text")
    links, tables, records = {}, [], []
    roles = dict(ROLES)
    helpers = {**EXPECTED, **OTHER, **RING}
    if access:
        require(not (ring or drivers or niche or fused or control), "accessor build")
        roles[0x3bcc440] = "13from_follower"
        helpers.update({t: roles[t] for t in ACCESS})
    if fused:
        require(niche == "child", "fused caller")
        roles[0x3bcc440] = "13from_follower"
        helpers[0x3bcc440] = roles[0x3bcc440]
        helpers[0x3dda220] = "6gather"
    root, = [a for a, (name, _) in probe.symbols.items() if name.endswith("11add_deposit")]

    def bind(t, a):
        require(links.setdefault(t, a) == a, f"inconsistent destination {t:x} {a:x} {links[t]:x}")

    def field(t, a, u, o):
        dst = destination(body(node, t), t, u)
        src = destination(body(probe, a), a, o)
        bind(dst, src)
        typ, add, idx = text[a+o]
        sym = syms.get_symbol(idx).name
        row = dict(offset=o, width=4, type=typ, addend=add, symbol=sym, node_offset=u,
                   target_va=dst, probe_va=src)
        if dst in SLOTS:
            fn, name = SLOTS[dst]
            got = v.meaning(data, probe.sections, probe.dynamic, probe.symbols, 41, src)
            require(typ == 9 and add == -4 and name in sym and name in got
                    and binding(node, dst) == fn and fn in node.frames, "GOT")
            row.update(function=fn, linked=got)
            if dst in (0x64e9eb8, 0x64ea540, 0x64eabf8, 0x64eae90, 0x64e67d0, 0x64e66c8):
                bind(fn, binding(probe, src))
            if dst in (0x64e92d8, 0x64e56e8, 0x64e67d0, 0x64e66c8):
                row.update(node_length=size(node, fn), probe_length=size(probe, binding(probe, src)))
        elif dst in EXTERNAL:
            require(typ == 9 and add == -4 and sym == EXTERNAL[dst]
                    and sym == node.dynamic[dst] == probe.dynamic[src], "external symbol")
        elif dst == c.RESUME:
            require((typ, add, sym) == (4, -4, "_Unwind_Resume"), "resume")
            row["slot"] = c.resume(elf, probe.read, src)
            row["target_slot"] = c.resume(node_elf, node.read, dst)
        elif dst in node.frames:
            pc_rela(text, syms, a+o, src-a-o-4, 4)
            name, length = probe.symbols[src]
            role = (roles if t == ROOT else helpers)[dst]
            require(role in name and size(probe, src) == length, "callee")
            row.update(callee=name, target_size=size(node, dst), linked_size=length)
        else:
            pc_rela(text, syms, a+o, src-a-o-4, 2)
            if dst in TABLES or dst in CELLS:
                n, targets = (0, TABLES[dst]) if dst in TABLES else (CELLS[dst][0], [CELLS[dst][1]])
                l, r = table(node, dst, n), verify_table(probe, src, n, targets)
                require(list(targets) == l["functions"], "dynamic targets")
                for p, q in zip(targets, r["functions"], strict=True):
                    bind(p, q)
                if l not in [z["node"] for z in tables]:
                    for i, p in enumerate(targets):
                        q = r["functions"][i]
                        offset = 0 if n else 24+8*i
                        with patch.dict(probe.dynamic, {src+offset: hex(q+1)}):
                            reject(verify_table, probe, src, n, targets)
                    with patch.dict(probe.dynamic, {src+8: hex(src)}):
                        reject(table, probe, src, n)
                    tables.append(dict(node=l, probe=r))
            elif dst in (0x64fdaf8, 0x64fd9a8):
                require(node.read(dst, 4) == probe.read(src, 4) == b"\x03\0\0\0", "Once")
            elif dst in LITERALS:
                value = LITERALS[dst]
                require(node.read(dst, len(value)) == probe.read(src, len(value)) == value, "assertion")
                row.update(literal=value.decode())
            elif dst == 0x459348:
                require(node.read(dst, 8) == probe.read(src, 8) == bytes(8), "token zero")
            else:
                l, r = location(node, dst), location(probe, src)
                if dst not in (0x648ba50, 0x6487460, 0x647dc88):
                    require(l == r, "panic location")
                row.update(node_location=l, probe_location=r)
        return row

    ns, nt = decode(node, ROOT)
    ps, pt = decode(probe, root)
    if access:
        require(len(nt) == len(pt) == 19 and size(node, ROOT) == 2367
                and size(probe, root) == probe.symbols[root][1] == 2325, "access caller")
        calls = [field(ROOT, root, u, o) for (u, _), (o, _) in zip(nt, pt, strict=True)]
        for f in calls:
            op = b"\xff\x15" if f["type"] == 9 else b"\xe8"
            for im, a, off in [(node, ROOT, f["node_offset"]), (probe, root, f["offset"])]:
                require(im.read(a+off-len(op), len(op)) == op, "access caller form")
        left = node.extract(ROOT, 2367, [dict(f, offset=f["node_offset"]) for f in calls])
        right = probe.extract(root, 2325, calls)
        require(len(left["edges"]) == len(right["edges"]) == 8, "access protected calls")
        for l, r in zip(left["edges"], right["edges"], strict=True):
            require((links[l["destination"]], l["action"]) ==
                    (r["destination"], r["action"]), "access LSDA")
        caller = dict(node=left, probe=right, calls=calls,
                      node_body=body(node, ROOT).hex(), probe_body=body(probe, root).hex())
        targets = list(ACCESS) if access is True else [access]
    elif niche:
        require(niche in (7, 11, "child") and len(nt) == 19, "time build")
        wide = niche == 11
        require((size(probe, root), len(pt)) ==
                {11: (2341, 19), 7: (2296, 18), "child": (2325, 19)}[niche], "caller")
        if niche == 7:
            unwrap = [a for _, a in pt if a in probe.dynamic and
                      "unwrap_failed" in probe.symbols.get(binding(probe, a), ("",))[0]]
            require(len(unwrap) == 1, "single unwrap")
        paths = []
        for i, t, vec, step, search in [
            (4, 0x3cd3dd0, 0x3dd65d0, 0x3905690, 0x45525a0),
            (7, 0x3cd3550, 0x3dd3680, 0x3913600, 0x45578e0),
        ]:
            u, dst = nt[i]
            o, a = pt[i]
            require(dst == t and size(probe, a) == probe.symbols[a][1], "entry")
            edge = field(ROOT, root, u, o)
            require(body(node, ROOT)[u-1] == body(probe, root)[o-1] == 0xe8, "deposit call")
            calls = []
            for off, other, child in [(197, 208, vec), (327, 375, step), (386, 431, search),
                                      (695 if i == 4 else 711, 983 if i == 4 else 999, step)]:
                pos = off if wide else other
                require(body(node, t)[off-1] == body(probe, a)[pos-1] == 0xe8 and
                        (off, child) in decode(node, t)[1] and
                        (pos, destination(body(probe, a), a, pos)) in decode(probe, a)[1], "map call")
                calls.append(field(t, a, off, pos))
            paths.append(dict(edge=edge, calls=calls, node=t, probe=a, length=size(probe, a)))
        for i in (6, 10):
            require(nt[i][1] == 0x3905690 and pt[i][1] == links[0x3905690], "shared consuming step")
            field(ROOT, root, nt[i][0], pt[i][0])
        targets = [0x3dd65d0, 0x3dd3680, 0x45525a0, 0x45578e0]
        targets += [0x3cd3dd0, 0x3cd3550] if wide else [0x3905690, 0x3913600]
        if niche == "child":
            calls = [field(ROOT, root, u, o) for (u, _), (o, _) in zip(nt, pt, strict=True)]
            for f in calls:
                op = b"\xff\x15" if f["type"] == 9 else b"\xe8"
                for im, a, off in [(node, ROOT, f["node_offset"]), (probe, root, f["offset"])]:
                    require(im.read(a+off-len(op), len(op)) == op, "child caller form")
            left = node.extract(ROOT, 2367, [dict(f, offset=f["node_offset"]) for f in calls])
            right = probe.extract(root, 2325, calls)
            require(len(left["edges"]) == len(right["edges"]) == 8, "child protected calls")
            for l, r in zip(left["edges"], right["edges"], strict=True):
                require((links[l["destination"]], l["action"]) ==
                        (r["destination"], r["action"]), "child LSDA")
            snapshot = []
            for t, index, dst in [(0x3bcc440, 0, 0x3dda220), (0x3dda220, 0, 0x37c2a90),
                                  (0x3dda220, 3, 0x37c2a90)]:
                a = links[t]
                u, d = decode(node, t)[1][index]
                o, _ = decode(probe, a)[1][index]
                require(d == dst and body(node, t)[u-1] == body(probe, a)[o-1] == 0xe8,
                        "child snapshot")
                snapshot.append(field(t, a, u, o))
            caller = dict(node=left, probe=right, calls=calls, snapshot=snapshot,
                          node_body=body(node, ROOT).hex(), probe_body=body(probe, root).hex())
            targets += [0x37c2a90, 0x44e42a0, 0x44e46e0]
            if fused:
                targets += [0x3bcc440, 0x3dda220, 0x43bd910, 0x43bd550,
                            0x3d99730, 0x4563a70, 0x436e0a0, 0x3883480, 0x3d79150, 0x358b000, AMOUNT,
                            *GET, HASH, WRITE, *FIND, *SEARCH, *DEFAULT, *SHIMS]
    elif drivers:
        # Follow the two actual instantiations even when their callers differ.
        require(drivers in (2, 3) and len(pt) == len(nt) == 19, "driver build")
        paths = []
        for parent, index, child in [(ROOT, 3, 0x3bcc440), (0x3bcc440, 2, 0x3883480),
                                     (0x3bcc440, 5, 0x64e92d8), (0x3883480, 6, 0x64e56e8)]:
            addr = root if parent == ROOT else links[parent]
            u, dst = decode(node, parent)[1][index]
            o, src = decode(probe, addr)[1][index]
            require(dst == child, "constructor edge")
            edge = field(parent, addr, u, o)
            op = b"\xff\x15" if child in SLOTS else b"\xe8"
            for im, pc, off in [(node, parent, u), (probe, addr, o)]:
                require(im.read(pc+off-len(op), len(op)) == op, "constructor call form")
            paths.append(dict(node=parent, probe=addr, edge=edge))
            if child in SLOTS:
                fn = binding(probe, src)
                require(syms.get_symbol(text[addr+o][2])["st_value"] == fn, "driver symbol")
                bind(binding(node, dst), fn)

        dims = [size(probe, a) for a in (root, links[0x3bcc440], links[0x3883480])]
        require(dims == ([2277, 330, 425] if drivers == 2 else [2341, 354, 384]), "callers")
        targets = []
        controls = []
        for slot, t, drift, _, _ in SORTS:
            a = links[t]
            x, y = body(node, t), body(probe, a)
            require(len(x) == len(y) == probe.symbols[a][1] == 268, "driver extents")
            expected = [0x64df498, 0x64df480, drift, 0x64df4a0, 0x64df498, 0x64df4a0, c.RESUME]
            us, os = refs(node, t), refs(probe, a)
            require(os == sorted(i-a for i in text if a <= i < a+268), "driver RELA")
            edges = [field(t, a, u, o) for u, o in zip(us, os, strict=True)]
            require([e["target_va"] for e in edges] == expected, "driver edges")
            require(size(probe, links[drift]) == (1333 if drivers == 2 else 1683), "loop extent")
            for e in edges:
                op = b"\xff\x15" if e["type"] == 9 else b"\xe8"
                for code, j in ((x, e["node_offset"]), (y, e["offset"])):
                    require(code[j-len(op):j] == op, "driver call form")
            if drivers == 2:
                targets.append(t)
            else:
                require(us[0] == 104 and os[0] == 114 and us[1:] == os[1:], "moved error call")
                require(x[61:63] == b"\x72\x2d" and y[61:63] == b"\x73\x0a", "scratch branch")
                reject(validate, y, x, a, t, edges)
                controls.append(dict(node=t, probe=a, node_body=x.hex(), probe_body=y.hex(), fields=edges))
        for pair in list(zip(*SORTS))[:3]:
            require(len({links[t] for t in pair}) == 2, "driver aliases")
        for slot, t, drift, _, _ in SORTS:
            other = next(d for d in DRIFT if d != drift)
            def path():
                require(binding(probe, links[slot]) == links[t] and
                        destination(body(probe, links[t]), links[t], 168) == links[drift], "sort path")
            path()
            with patch.dict(links, {drift: links[other]}):
                reject(path)
            twin = next(fn for _, fn, *_ in SORTS if fn != t)
            with patch.dict(probe.dynamic, {links[slot]: hex(links[twin])}):
                reject(path)
    elif ring:
        require(len(nt) == 19 and len(pt) == 18 and size(probe, root) == 2296, "ring caller")
        calls, accessors = [], []
        # The probe has only one unwrap call before the two cleanup calls.
        for i, j in ((5, 5), (6, 6), (8, 8), (10, 10), (11, 11), (15, 14), (16, 15)):
            u, t = nt[i]
            o, a = pt[j]
            calls.append(field(ROOT, root, u, o))
            if t in ACCESS:
                x, y = body(node, t), body(probe, a)
                # The tree arm inlines insert_entry. Follow only the separate ring call.
                left, right = decode(node, t)[1][1], decode(probe, a)[1][1]
                require(left[1] == ACCESS[t][1] and x[left[0]-1] == y[right[0]-1] == 0xe8,
                        "ring call")
                edge = field(t, a, left[0], right[0])
                accessors.append(dict(node=t, probe=a, node_body=x.hex(), probe_body=y.hex(), call=edge))
        caller = dict(probe=root, probe_body=body(probe, root).hex(), edges=calls, all_calls=pt)
        targets = [*RING, 0x44e42a0, 0x44e46e0, 0x43bd550]
    else:
        require(len(pt) == len(nt) == 19 and size(node, ROOT) == 2367
                and size(probe, root) == probe.symbols[root][1] == 2341, "deposit extent")
        calls = [field(ROOT, root, u, o) for (u, _), (o, _) in zip(nt, pt, strict=True)]
        require([u for u, t in nt if t == AMOUNT] == [116, 648], "two calls")
        for f in calls:
            opcode = b"\xff\x15" if f["type"] == 9 else b"\xe8"
            for im, a, off in [(node, ROOT, f["node_offset"]), (probe, root, f["offset"])]:
                require(im.read(a+off-len(opcode), len(opcode)) == opcode, "call form")
        left = node.extract(ROOT, 2367, [dict(f, offset=f["node_offset"]) for f in calls])
        right = probe.extract(root, 2341, calls)
        require(len(left["edges"]) == len(right["edges"]) == 8, "protected calls")
        for l, r in zip(left["edges"], right["edges"], strict=True):
            require((links[l["destination"]], l["action"]) == (r["destination"], r["action"]), "LSDA")
        blocks = difflib.SequenceMatcher(None, ns, ps, autojunk=False).get_matching_blocks()
        caller = dict(node=left, probe=right, calls=calls, alignment=blocks,
                      node_body=body(node, ROOT).hex(), probe_body=body(probe, root).hex(),
                      aligned=sum(z.size for z in blocks), instructions=[len(ns), len(ps)])
        accessors = []
        for t, pair in ACCESS.items():
            a = links[t]
            x, y = body(node, t), body(probe, a)
            require(len(x) != len(y), "unmatched accessor")
            node_offsets, probe_offsets = refs(node, t), refs(probe, a)
            require(probe_offsets == sorted(i-a for i in text if a <= i < a+len(y)), "accessor fields")
            fields = [field(t, a, u, o) for u, o in zip(node_offsets, probe_offsets, strict=True)]
            require([f["target_va"] for f in fields] == [*pair, 0x7c624d, 0x647dc88, 0x64df770],
                    "entry, deque, literal, location, expect")
            for code, offsets in ((x, node_offsets), (y, probe_offsets)):
                require(all(code[o-1] == 0xe8 for o in offsets[:2]) and
                        code[offsets[-1]-2:offsets[-1]] == b"\xff\x15", "accessor calls")
            accessors.append(dict(node=t, probe=a, node_body=x.hex(), probe_body=y.hex(), fields=fields))

        targets = [AMOUNT, *GET, HASH, WRITE, *FIND, *SEARCH, *DEFAULT, *SHIMS, *MAP, *TREE]

    unmatched_sorts = []
    if not ring and not drivers and not niche and not access:
        targets += ([] if control else list(DRIFT)) + list(QUICK)
    for t in targets:
        if t == (0x42bb970 if control else 0x3e50b90):
            for slot, start, drift, recur, quick in SORTS:
                bind(start, binding(probe, links[slot]))
                # Trace the driver and the four calls into each quicksort. The
                # control also has a length mismatch at the inner loop.
                for va, n, m, expected in [
                    (start, 268, 295, [0x64df498, 0x64df480, drift, 0x64df4a0,
                                       0x64df498, 0x64df4a0, c.RESUME]),
                    (drift, 1683, 1697 if control else 1683, [recur, *([0x64dfb50]*3), 0x64df508, recur, recur,
                                         0x64df508, 0x64dfb50, 0x64dfb50, recur]),
                ]:
                    addr = links[va]
                    x, y = body(node, va), body(probe, addr)
                    require(len(x) == n and len(y) == m == probe.symbols[addr][1], "sort extent")
                    us, os = refs(node, va), refs(probe, addr)
                    require(os == sorted(k-addr for k in text if addr <= k < addr+m), "sort fields")
                    edges = [field(va, addr, u, o) for u, o in zip(us, os, strict=True)]
                    require([f["target_va"] for f in edges] == expected, "sort callees")
                    for f in edges:
                        op = b"\xff\x15" if f["type"] == 9 else b"\xe8"
                        for code, j in ((x, f["node_offset"]), (y, f["offset"])):
                            require(code[j-len(op):j] == op, "sort call form")
                    if n != m:
                        unmatched_sorts.append(dict(node=va, probe=addr, node_body=x.hex(),
                                                    probe_body=y.hex(), fields=edges))
                require(binding(node, recur) == quick, "quicksort slot")
            for pair in zip(*SORTS):
                require(len({links[u] for u in pair}) == 2, "distinct sort specializations")
        a = links[t]
        x, y = body(node, t), body(probe, a)
        require(helpers[t] in probe.symbols[a][0] and len(x) == len(y) == probe.symbols[a][1],
                f"helper role and extent {t:x} {len(x)} {len(y)}")
        for im, start in [(node, t), (probe, a)]:
            sec, = [s for s in im.sections if s["name"] == ".text"]
            require(sec["address"] <= start and start+len(x) <= sec["address"]+sec["size"], "text")
        offsets = sorted(i-a for i in text if a <= i < a+len(y))
        require(refs(node, t) == refs(probe, a) == offsets, "complete RELA")
        fields = [field(t, a, i, i) for i in offsets]
        def complete(candidate, rows):
            # A recursive call to self can have the same displacement in both ELFs.
            require([r["offset"] for r in rows] == offsets, "missing compiler field")
            return validate(candidate, x, a, t, rows)

        metrics = complete(y, fields)
        for i in range(len(y)):
            bad = bytearray(y)
            bad[i] ^= 1
            reject(validate, bad, x, a, t, fields)
        for j in range(len(fields)):
            reject(complete, y, fields[:j]+fields[j+1:])
        reject(validate, y[:-1], x, a, t, fields)
        l, r = node.extract(t, len(x), fields), probe.extract(a, len(y), fields)
        for item in (l, r):
            for key in ("frame", "common"):
                c.checked(item, key, bytes.fromhex(item[key]))
        lf, rf = bytes.fromhex(l["frame"]), bytes.fromhex(r["frame"])
        if t in (0x3dda220, 0x3dd65d0, 0x3dd3680, 0x3913600, 0x36f5260, 0x37022f0, 0x4390c40, 0x3905690, 0x37c2a90, 0x34da2f0, 0x34e2b60, 0x3883480, 0x358b000, 0x3d79150, 0x3bcc440, 0x4563a70, 0x3cd3dd0, 0x3cd3550):
            lc, rc = bytes.fromhex(l["common"]), bytes.fromhex(r["common"])
            require(lc[:19]+lc[23:] == rc[:19]+rc[23:], "personality CIE")
            require(l["sites"] == r["sites"] and l["table"] == r["table"], "LSDA")
            for src, dst in zip(l["edges"], r["edges"], strict=True):
                require(links[src["destination"]] == dst["destination"], "protected edge")
            require(lf[12:17] == rf[12:17] and lf[21:].rstrip(b"\0") == rf[21:].rstrip(b"\0"),
                    "protected frame")
        else:
            require(l["lsda"] is None and r["lsda"] is None and l["common"] == r["common"], "CIE")
            require(lf[12:] + (bytes(4) if t == 0x455e070 else b"") == rf[12:], f"frame instructions {t:x}")
        if t in SHIMS:
            for raw in (x, y):
                indirect = [i.op_str for i in DIS.disasm(raw, 0)
                            if i.mnemonic == "call" and "rip" not in i.op_str]
                require(indirect == ["qword ptr [rbx]"], "initializer dispatch")
        records.append(dict(node=l, probe=r, node_body=x.hex(), probe_body=y.hex(),
                            fields=fields, metrics=metrics))
    require(len(set(links[t] for t in targets)) == len(targets), "aliases")
    if access:
        for h in records:
            t = h["node"]["start"]
            pair = ACCESS[t]
            fields = h["fields"]
            require([f["target_va"] for f in fields] == [*pair, 0x7c624d, 0x647dc88, 0x64df770],
                    "entry, deque, literal, location, expect")
            require([f["type"] for f in fields] == [4, 4, 2, 2, 9] and
                    fields[3]["node_location"] == "base/src/l1_map/entry.rs:64:17", "access operands")
            for side in ("node", "probe"):
                code = bytes.fromhex(h[side+"_body"])
                require(all(code[f["offset"]-1] == 0xe8 for f in fields[:2])
                        and code[-6:-4] == b"\xff\x15", "insertion calls")
        return dict(linked=digest(data), root=root, caller=caller, helpers=records)
    if niche:
        for row, step in zip(records[:2], (0x3905690, 0x3913600), strict=True):
            sites = [f for f in row["fields"] if f["target_va"] == step]
            require(len(sites) == 5 and all(f["probe_va"] == links[step] for f in sites), "five calls")
            other = links[0x3913600 if step == 0x3905690 else 0x3905690]
            require(other != links[step], "different row strides")
            # Redirect every exit edge to the other consuming iterator in memory.
            for site in sites:
                a, t = row["probe"]["start"], row["node"]["start"]
                bad = bytearray.fromhex(row["probe_body"])
                o = site["offset"]
                struct.pack_into("<i", bad, o, other-a-o-4)
                reject(validate, bad, bytes.fromhex(row["node_body"]), a, t, row["fields"])
        return dict(linked=digest(data), root=root, calls=pt, paths=paths, helpers=records,
                    **({"caller": caller} if niche == "child" else {}),
                    **({"tables": tables} if fused else {}))
    if drivers:
        return dict(linked=digest(data), paths=paths, caller_lengths=dims,
                    helpers=records, mismatches=controls)
    if ring:
        require(links[0x43bbe20] != links[0x43bc2f0], "distinct row sizes")
        return dict(linked=digest(data), caller=caller, helpers=records, unmatched_accessors=accessors)
    for cell, (n, _) in CELLS.items():
        require(links[cell]+n == links[cell+n], "state displacement")
    require(len(tables) == 4, "lazy tables")
    def sorts():
        slots = [links[t] for t in (0x64e92d8, 0x64e56e8)]
        require(len(set(slots)) == 2, "distinct sort slots")
        targets = [binding(probe, slot) for slot in slots]
        require(len(set(targets)) == 2, "distinct sort functions")
        return targets

    first_sort, _ = sorts()
    with patch.dict(probe.dynamic, {links[0x64e56e8]: hex(first_sort)}):
        reject(sorts)
    with patch.dict(links, {0x64e92d8: links[0x64e56e8]}):
        reject(sorts)
    for index, (_, _, drift, recur, quick) in enumerate(SORTS):
        for im, a, slot, fallback in [(node, quick, recur, drift),
                                      (probe, links[quick], links[recur], links[drift])]:
            def recursion():
                code = body(im, a)
                require(destination(code, a, 865) == slot and binding(im, slot) == a
                        and destination(code, a, 1404) == fallback, "recursive pair")
            recursion()
            twin = SORTS[1-index][-1]
            for wrong in (a+1, twin if im is node else links[twin]):
                with patch.dict(im.dynamic, {slot: hex(wrong)}):
                    reject(recursion)
    step = 0x3905690
    b = links[step]
    x, y = body(node, step), body(probe, b)
    require(len(x) == len(y) == 938, "tree step length")
    offsets = sorted(i-b for i in text if b <= i < b+len(y))
    excluded = {o+k for o in offsets for k in range(4)}
    diff = [i for i, (u, w) in enumerate(zip(x, y)) if u != w and i not in excluded]
    require(diff and diff[0] == 23, "expected tree step mismatch")
    residual = dict(node=step, probe=b, node_body=x.hex(), probe_body=y.hex(),
                    fields=offsets, differences=diff)
    return dict(sha256=v.SHA, linked=digest(data), caller=caller, tables=tables, helpers=records,
                unmatched_step=residual, unmatched_accessors=accessors, unmatched_sorts=unmatched_sorts)


def narrow_control(data):
    im = Image(data, False)
    root, = [a for a, (name, _) in im.symbols.items() if name.endswith("11add_deposit")]
    calls = decode(im, root)[1]
    require(len(calls) == 18, "narrow control")
    rows = []
    for j in (5, 8):
        accessor = calls[j][1]
        insert = decode(im, accessor)[1][1][1]
        grow = binding(im, decode(im, insert)[1][0][1])
        one = binding(im, decode(im, grow)[1][0][1])
        finish = decode(im, one)[1][0][1]
        require("insert_mut" in im.symbols[insert][0] and "4grow" in im.symbols[grow][0]
                and "grow_one" in im.symbols[one][0] and "finish_grow" in im.symbols[finish][0]
                and size(im, one) == 94 and size(im, finish) == 161, "specialized alignment")
        rows.append(dict(accessor=accessor, insert=insert, grow=grow, one=one, finish=finish,
                         one_body=body(im, one).hex(), finish_body=body(im, finish).hex()))
    require(rows[0]["one"] != rows[1]["one"] and rows[0]["finish"] == rows[1]["finish"], "growth links")
    return dict(sha256=digest(data), caller=root, calls=calls, rows=rows)


def tree_control(data, single):
    im = Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), "text")
    start, = [a for a, (name, _) in im.symbols.items() if name.endswith("11add_deposit")]
    constructor = decode(im, start)[1][3][1]
    tree = decode(im, constructor)[1][2][1]
    off, dst = decode(im, tree)[1][6]
    raw = body(im, tree)
    dims = (size(im, constructor), len(raw))
    require("BTreeMap" in im.symbols[tree][0] and "9from_iter" in im.symbols[constructor][0],
            "constructor pair")
    if single:
        typ, add, idx = text[tree+off]
        require(dims == (353, 384) and raw[off-2:off] == b"\xff\x15" and (typ, add) == (9, -4)
                and "driftsort_main" in syms.get_symbol(idx).name, "tree GOT")
        fn = binding(im, dst)
    else:
        require(dims == (354, 383) and raw[off-1] == 0xe8, "direct tree sort")
        pc_rela(text, syms, tree+off, dst-tree-off-4, 4)
        fn = dst
    require("driftsort_main" in im.symbols[fn][0], "tree sort role")
    return dict(sha256=digest(data), constructor=constructor, map_body=body(im, constructor).hex(),
                tree=tree, tree_body=raw.hex(), offset=off, destination=dst, sort=fn)


def direct_control(data):
    im = Image(data, False)
    start, = [a for a, (name, _) in im.symbols.items() if name.endswith("11add_deposit")]
    constructor = decode(im, start)[1][3][1]
    off, callee = decode(im, constructor)[1][5]
    raw = body(im, constructor)
    text, syms = relocs(ELFFile(io.BytesIO(data)), "text")
    pc_rela(text, syms, constructor+off, callee-constructor-off-4, 4)
    require(len(raw) == 352 and raw[off-1] == 0xe8 and "driftsort_main" in im.symbols[callee][0],
            "sort control")
    return dict(sha256=digest(data), constructor=constructor, body=raw.hex(), offset=off, sort=callee)


def control(data):
    im = Image(data, False)
    start, = [a for a, (name, _) in im.symbols.items() if name.endswith("11add_deposit")]
    amount = decode(im, start)[1][0][1]
    keys = [decode(im, amount)[1][i][1] for i in (0, 2)]
    hashes = [decode(im, k)[1][0][1] for k in keys]
    a = hashes[0]
    require(hashes == [a, a] and size(im, a) == 355 and "4hash" in im.symbols[a][0], "control")
    return dict(sha256=digest(data), keys=keys, hashes=hashes, body=body(im, a).hex())


def demotions(first, second):
    require(first.resolve() != second.resolve(), "distinct builds")
    binary = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(binary) == v.SHA, "target")
    node = Image(binary, True)
    result = dict(sha256=v.SHA)
    for n in (11, 7, "child"):
        name = "child" if n == "child" else f"niche{n}"
        data = (first/name).read_bytes()
        require(data == (second/name).read_bytes(), "niche image drift")
        result[name] = compare(node, data, niche=n)
    # Check whether the new follower layout costs any of the primary matches.
    # Keep a compact replay digest for the repeated measurements.
    primary = compare(node, (first/"niche11").read_bytes())
    rows = {h["node"]["start"]: h for h in primary["helpers"]}
    require(len(rows) == 39 and all(h == rows[h["node"]["start"]]
                                   for h in result["niche11"]["helpers"][-2:]), "entry replay")
    result["primary"] = dict(
        digest=digest(json.dumps(primary, sort_keys=True).encode()),
        helpers=[[t, h["probe"]["start"], h["metrics"]["raw_equal_bytes"]] for t, h in rows.items()])
    for name in ("niche11", "niche7", "child"):
        record = result[name]["helpers"][1]
        for key in ("node_body", "probe_body"):
            code = bytes.fromhex(record[key])
            require(code[393:401].hex() == "8b4c102485c97448"
                    and code[454:468].hex() == "894dfc4889450049ffc44883c548", "marker")
    data = (first/"sorted").read_bytes()
    require(data == (second/"sorted").read_bytes(), "plain image drift")
    plain = Image(data, False)
    root, = [a for a, (name, _) in plain.symbols.items() if name.endswith("11add_deposit")]
    entry = decode(plain, root)[1][7][1]
    vec = decode(plain, entry)[1][0][1]
    require(size(plain, root) == 2341 and size(plain, entry) == 1119
            and size(plain, vec) == 753 and "SpecFromIter" in plain.symbols[vec][0], "plain control")
    marked = Image((first/"niche11").read_bytes(), False)
    masks = []
    for l, r in [(root, result["niche11"]["root"]), (entry, rows[0x3cd3550]["probe"]["start"])]:
        offsets = refs(plain, l)
        for im, a in [(plain, l), (marked, r)]:
            text, _ = relocs(ELFFile(io.BytesIO(im.data)), "text")
            require(offsets == refs(im, a) == sorted(i-a for i in text if a <= i < a+size(im, a)),
                    "plain caller fields")
        fields = {i+k for i in offsets for k in range(4)}
        require(all(i in fields or x == y for i, (x, y) in
                    enumerate(zip(body(plain, l), body(marked, r), strict=True))), "caller change")
        masks.append(offsets)
    result["plain"] = dict(linked=digest(data), root=root, entry=entry, collector=vec,
                           body=body(plain, vec).hex(), caller_fields=masks)
    return result


if __name__ == "__main__" and sys.argv[1:2] == ["--demotions"]:
    print(json.dumps(demotions(*map(Path, sys.argv[2:])), indent=1, sort_keys=True))
    sys.exit(0)


if __name__ == "__main__":
    first, second = map(Path, sys.argv[1:])
    binary = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(binary) == v.SHA, "target")
    for name in ("drivers2", "drivers3", "sorted", "linked", "control", "direct", "prior", "single", "ring7", "ring10", "aligned"):
        require((first/name).read_bytes() == (second/name).read_bytes(), "build drift")
    node = Image(binary, True)
    result = compare(node, (first/"sorted").read_bytes())
    for opt in (2, 3):
        result[f"drivers{opt}"] = compare(node, (first/f"drivers{opt}").read_bytes(), drivers=opt)
    prior = compare(node, (first/"linked").read_bytes(), control=True)
    require(len(prior["unmatched_sorts"]) == 4 and len(result["unmatched_sorts"]) == 2,
            "drift loop control")
    result["default_base"] = dict(linked=prior["linked"], unmatched_sorts=prior["unmatched_sorts"],
                                  callers=[h for h in prior["helpers"]
                                           if h["node"]["start"] in (0x3bcc440, 0x3883480)])
    result["aligned"] = compare(node, (first/"aligned").read_bytes(), ring=True)
    result["ring7"] = narrow_control((first/"ring7").read_bytes())
    data = (first/"ring10").read_bytes()
    im = Image(data, False)
    root, = [a for a, (name, _) in im.symbols.items() if name.endswith("11add_deposit")]
    calls = decode(im, root)[1]
    step, nxt = calls[6][1], calls[11][1]
    require(len(calls) == 19 and calls[10][1] == step and size(im, step) == 938 and size(im, nxt) == 5
            and "dying_next" in im.symbols[step][0] and "tree_next" in im.symbols[nxt][0], "CGU control")
    text, _ = relocs(ELFFile(io.BytesIO(data)), "text")
    offsets = sorted(i-step for i in text if step <= i < step+938)
    excluded = {o+k for o in offsets for k in range(4)}
    ring10_diff = [i for i, (x, y) in enumerate(zip(body(node, 0x3905690), body(im, step), strict=True))
                   if i not in excluded and x != y]
    require(len(ring10_diff) == 769 and ring10_diff[0] == 23, "ring10 cursor mismatch")
    result["ring10"] = dict(fields=offsets, differences=ring10_diff, sha256=digest(data), caller=root, calls=calls, step=body(im, step).hex(),
                            next=body(im, nxt).hex())
    for label in ("prior", "single"):
        result[label] = tree_control((first/label).read_bytes(), label == "single")
    result["control"] = control((first/"control").read_bytes())
    result["direct"] = direct_control((first/"direct").read_bytes())
    print(json.dumps(result, indent=1, sort_keys=True))
