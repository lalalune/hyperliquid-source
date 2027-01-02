#!/usr/bin/env python3
"""RE-009: the #115 slot 32 `vtg` subtree with populated records.

Reads artifacts/node/115/hl-node as data (never executes it). Static part:
FDE extents and body digests of the visitors, constructors and byte writers
on the slot 32 path, five-word descriptors, relocated call slots and the
instructions the README cites. Dynamic part (tools/x86_115.py, emulate_vtg.py):

* the records map visitor 0x4da1ba0 hands over records through
  emulate.Emulator (RE-009-node115-tracker-map-traversal), ring and tree arm;
* the real runner 0x4e1bea0 is run on the handed-over lists, building [32,2]
  with the record visitor 0x534b990, the Option visitor 0x532e630, the inner
  map visitor 0x4d9ead0 and the leaf constructors;
* the whole slot is run from the slot visitor 0x57c0c70;
* the map value visitor 0x534b640 is run on populated sets.

Every tree read back from interpreter memory must equal the independent model
in vtg_reference.py; its reduction gives oracle.tsv. Controls cover the Some
arm, a non-empty inner map, collector shape errors and two byte mutations.
records.json and oracle.tsv are rebuilt and compared with the committed files
(`--write` regenerates them).
"""

import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TRAVERSAL = HERE.parent / "RE-009-node115-tracker-map-traversal"
sys.path[:0] = [str(ROOT / "tools"), str(TRAVERSAL), str(HERE)]

import capstone  # noqa: E402
import x86_115 as X  # noqa: E402
import emulate as E  # noqa: E402  (traversal packet)
import reference as T  # noqa: E402  (traversal packet: native ring order)
import emulate_vtg as V  # noqa: E402
import vtg_reference as R  # noqa: E402
from elf_index import sections  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PINS = {
    "tools/x86_115.py": "9bcfa7339e2ba137e47f7be9172dc14fd22a135e5352e9647961a9e97b346a0f",
    "research/work-items/RE-009-node115-tracker-map-traversal/emulate.py":
        "09fd4ef13010c577504967c7e0601a7b2aa7f00bf434738b1c03403f3913e937",
    "research/work-items/RE-009-node115-tracker-map-traversal/reference.py":
        "99340718573d8e9d4378534e684cede89a399116feb7fe64778251f8181f8d9f",
}

FUNCTIONS = {
    0x57C0C70: "slot 32 visitor: name +0x00, zero-width +0x38, records map +0x18",
    0x4E1BEA0: "runner: three (item, descriptor) lists into children 0, 1, 2",
    0x4DA1BA0: "records map visitor (stride 0x110, zero-sized key)",
    0x534B990: "record visitor: Option +0x00 into child 0, map +0xf0 into child 1",
    0x532E630: "Option visitor: None when dword [rdi] == 0x86",
    0x534B800: "record descriptor create: branch of two absent children",
    0x4D9DB00: "map descriptor create: branch of three absent children",
    0x4D3F7F0: "zero-sized visit: no bytes, 4 on a leaf",
    0x1419DF0: "zero-sized create: leaf writer",
    0x14196D0: "u64 create: leaf writer",
    0x14199B0: "u64 visit: LE64 append",
    0x141B600: "name create thunk",
    0x141A020: "leaf create behind slot 0x64df4f8",
    0x141B610: "name visit",
    0x141A8C0: "string writer: LE64 length, then the bytes",
    0x14CEAA0: "zero-width create: branch with no children",
    0x14CEAC0: "zero-width visit: 4 only on a branch with no children",
    0x4D9EAD0: "inner map visitor (record +0xf0)",
    0x534B640: "map value visitor: set +0x00 into child 0, set +0x20 into child 1",
    0x534B5F0: "map value descriptor create: branch of two absent children",
    0x4DA3220: "set visitor, 32-byte keys",
    0x4DA1F60: "set visitor, 20-byte keys",
    0x44EADE0: "32-byte key visit thunk",
    0x14CE9F0: "20-byte key visit thunk",
    0x44E7EC0: "32-byte key create thunk",
    0x14CE9E0: "20-byte key create thunk",
    0x141BB50: "32-byte writer",
    0x141B9B0: "20-byte writer",
    0x141A250: "reducer: leaf arm hashes the buffer only when its length is non-zero",
    0x4719570: "P visitor (not mapped): jump table 0x7d972c on the qword at +0",
}
DESCRIPTORS = {
    0x64A61D8: "name", 0x64A6250: "zero-width field", 0x64A6278: "records map",
    0x649CAB0: "zero-sized key", 0x649CAD8: "record", 0x649A6F0: "u64 count",
    0x649C858: "P (0xf0 bytes)", 0x649C880: "map value (0x40 bytes)",
    0x649C768: "32-byte key", 0x649CB00: "20-byte key",
}
SLOTS = {
    0x64DF560: 0x14196D0, 0x64DF538: 0x14199B0, 0x64E69C8: 0x47194F0, 0x64E69D0: 0x4719570,
    0x64DF4F8: 0x141A020, 0x64DF5E0: 0x141BB50, 0x64DF600: 0x141B9B0, 0x64DF480: 0x6355830,
    0x64DF4A0: 0x635DE30, 0x64DF488: 0x160BEE0, 0x64DF4A8: 0x141ADB0, 0x64DF510: 0x160B3A0,
    0x64DF518: 0x160BCD0,
}
# (address, instruction text); `->0x...` checks a rip-relative or direct target.
INSTRUCTIONS = [
    (0x57C0C7C, "lea rcx, ->0x64a61d8"), (0x57C0C88, "lea rcx, [rdi + 0x38]"),
    (0x57C0C91, "lea rcx, ->0x64a6250"), (0x57C0C9D, "add rdi, 0x18"),
    (0x57C0CA6, "lea rcx, ->0x64a6278"), (0x57C0CF3, "call ->0x4e1bea0"),
    (0x4E1BEB0, "cmp qword ptr [rdi], rcx"), (0x4E1BEBB, "cmp qword ptr [rdi + 0x10], 3"),
    (0x4E1BF17, "call qword ptr [rbx + 0x18]"), (0x4E1BF4E, "call qword ptr [rbx + 0x20]"),
    (0x534B9A9, "cmp qword ptr [rsi], rcx"), (0x534B9B4, "cmp qword ptr [rsi + 0x10], 2"),
    (0x534B9C6, "cmp qword ptr [r14], r15"), (0x534B9CB, "mov edi, 0x30"),
    (0x534B9DF, "mov qword ptr [rax], r15"), (0x534B9E2, "mov qword ptr [rax + 0x18], r15"),
    (0x534BA1C, "call ->0x532e630"), (0x534BA21, "cmp al, 4"), (0x534BA25, "add rbx, 0xf0"),
    (0x534BA2C, "add r14, 0x18"), (0x534BA3D, "call ->0x4d9db00"), (0x534BA5A, "call ->0x4d9ead0"),
    (0x532E645, "cmp dword ptr [rdi], 0x86"), (0x532E64D, "mov qword ptr [rsp + 8], 1"),
    (0x532E667, "cmp qword ptr [rsi + 0x10], 2"), (0x532E676, "lea rbx, [rax + 0x18]"),
    (0x532E68A, "call ->0x64df560"), (0x532E6AE, "mov qword ptr [rsp + 8], 0"),
    (0x532E6CC, "test r12, r12"), (0x532E6EC, "call ->0x64e69c8"), (0x532E709, "call ->0x64e69d0"),
    (0x532E715, "cmp r12, 1"), (0x532E72F, "call ->0x64df560"), (0x532E74F, "call ->0x64df538"),
    (0x4D3F7F0, "xor eax, eax"), (0x4D3F7F2, "cmp rax, qword ptr [rsi]"), (0x4D3F7F5, "seto al"),
    (0x4D3F7F8, "shl al, 2"), (0x4D3F7FB, "ret"),
    (0x1419DFE, "mov edi, 0x798"), (0x1419E15, "call ->0x64df488"), (0x1419E1B, "mov ebp, eax"),
    (0x1419E20, "movups xmm1, xmmword ptr ->0x457ae0"), (0x1419E2F, "movups xmm2, xmmword ptr ->0x457af0"),
    (0x1419E76, "mov edi, 0x8000"), (0x1419F89, "mov byte ptr [rbx + 0x8b], bpl"),
    (0x1419F0F, "mov qword ptr [rbx], 0x8000"), (0x1419F1A, "mov qword ptr [rbx + 0x10], 0"),
    (0x1419F22, "mov byte ptr [rbx + 0x18], 0"), (0x1419FC9, "mov qword ptr [r14], rax"),
    (0x14199D2, "cmp rdx, 8"), (0x14199DC, "mov qword ptr [rdx + rax], rcx"),
    (0x14CEAA3, "mov qword ptr [rdi], 0"), (0x14CEAB2, "mov qword ptr [rdi + 0x10], 0"),
    (0x14CEACB, "cmp qword ptr [rsi + 0x10], 1"), (0x14CEAD0, "adc al, 3"),
    (0x534B660, "cmp qword ptr [rsi + 0x10], 2"), (0x534B67B, "call ->0x4d9db00"),
    (0x534B698, "call ->0x4da3220"), (0x534B6A1, "add rbx, 0x20"), (0x534B6D3, "call ->0x4da1f60"),
    (0x44EADE0, "jmp ->0x64df5e0"), (0x14CE9F0, "jmp ->0x64df600"),
    (0x44E7EC0, "jmp ->0x64df4f8"), (0x14CE9E0, "jmp ->0x64df4f8"), (0x141B600, "jmp ->0x64df4f8"),
    (0x141A278, "cmp rax, rcx"), (0x141A2A4, "mov r13, qword ptr [r15 + 0x10]"), (0x141A2BF, "test r13, r13"), (0x141A2C2, "je ->0x141a2d8"),
    (0x141A2D2, "call ->0x64df510"), (0x141A2E8, "call ->0x64df518"),
    (0x141A3C5, "movabs rcx, 0x8000000000000001"), (0x141A3D2, "je ->0x141a3b0"),
    (0x471957A, "mov rcx, qword ptr [rdi]"), (0x471957D, "sub rcx, 0x14"), (0x4719581, "mov edx, 0x4d"),
    (0x4719586, "cmovae rdx, rcx"), (0x471958D, "lea rcx, ->0x7d972c"),
    (0x4719594, "movsxd rdx, dword ptr [rcx + rdx*4]"), (0x471959B, "jmp rdx"),
]
MUTATIONS = {
    "None discriminant 1 -> 2 (0x532e652)": ({0x532E652: 2}, "tree"),
    "None test 0x86 -> 0x85 (0x532e647)": ({0x532E647: 0x85}, "stop"),
}
SOME_TAGS = (0x0, 0x1, 0x85, 0x87, 0x186, 0xFFFFFF86)
LEAF_CREATES = (0x1419DF0, 0x14196D0, 0x141A020)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Static:
    def __init__(self):
        self.img = X.load_image()
        self.rel = self.img.relative()
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def qword(self, va):
        if va in self.rel:
            return self.rel[va]
        return struct.unpack_from("<Q", self.img.blob, self.img.offset(va))[0]

    def body(self, start):
        lo, hi = self.img.exact_fde(start)
        off = self.img.offset(lo)
        return hi, bytes(self.img.blob[off:off + hi - lo])

    def text_at(self, va):
        lo, hi = self.img.fde(va)
        off = self.img.offset(va)
        ins = next(self.md.disasm(bytes(self.img.blob[off:off + min(16, hi - va)]), va))
        text = f"{ins.mnemonic} {ins.op_str}".strip()
        m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", ins.op_str)
        if m:
            target = ins.address + ins.size + int(m[2], 16) * (1 if m[1] == "+" else -1)
            text = re.sub(r"(qword ptr )?\[rip [+-] 0x[0-9a-f]+\]", "->%#x" % target, text)
        elif ins.mnemonic in ("call", "jmp", "je") and re.fullmatch(r"0x[0-9a-f]+", ins.op_str):
            text = f"{ins.mnemonic} ->{ins.op_str}"
        return text

    def normalized(self, start):
        """Instruction texts with rip targets made absolute and branch targets
        inside the function made relative to its start."""
        end, data = self.body(start)
        out = []
        for ins in self.md.disasm(data, start):
            text = f"{ins.mnemonic} {ins.op_str}"
            m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", ins.op_str)
            if m:
                target = ins.address + ins.size + int(m[2], 16) * (1 if m[1] == "+" else -1)
                text = text.replace(m[0], "%#x" % target)
            elif ins.mnemonic.startswith("j") or ins.mnemonic == "call":
                if re.fullmatch(r"0x[0-9a-f]+", ins.op_str) and start <= int(ins.op_str, 16) < end:
                    text = "%s +%#x" % (ins.mnemonic, int(ins.op_str, 16) - start)
            out.append(text)
        return tuple(out)

    def jump_table(self, table, function):
        """Leading signed-dword entries (relative to the table) that land in
        the function's FDE, and the first entry that does not."""
        lo, hi = self.img.exact_fde(function)
        count = 0
        while True:
            rel = struct.unpack_from("<i", self.img.blob, self.img.offset(table + 4 * count))[0]
            if not lo <= table + rel < hi:
                return {"table": "%#x" % table, "entries_in_fde": count,
                        "next_entry_target": "%#x" % ((table + rel) & (2 ** 64 - 1))}
            count += 1

    def import_name(self, slot):
        found = {s["name"]: s for s in sections(self.img.blob)}
        symbols, strings = found[".dynsym"], found[".dynstr"]
        for slot_va, kind, _, index in self.img.relocations():
            if slot_va == slot and kind == 6:
                at = strings["offset"] + struct.unpack_from("<I", self.img.blob, symbols["offset"] + index * 24)[0]
                return self.img.blob[at:self.img.blob.index(b"\0", at)].decode()
        raise AssertionError("no GLOB_DAT at %#x" % slot)


def static_records(st):
    functions = {}
    for start, role in FUNCTIONS.items():
        end, data = st.body(start)
        functions["%#x" % start] = {"fde_end": "%#x" % end, "sha256": sha(data), "role": role}
    descriptors = {}
    for at, role in DESCRIPTORS.items():
        words = [st.qword(at + 8 * i) for i in range(5)]
        descriptors["%#x" % at] = {"role": role, "drop": "%#x" % words[0], "size": "%#x" % words[1],
                                   "align": words[2], "visit": "%#x" % words[3], "create": "%#x" % words[4]}
    for slot, target in SLOTS.items():
        if not (st.rel[slot] == target):
            raise AssertionError(hex(slot))
    if not (st.import_name(V.MEMCPY_SLOT) == "memcpy"):
        raise AssertionError()
    for va, expected in INSTRUCTIONS:
        got = st.text_at(va)
        if not (got == expected):
            raise AssertionError((hex(va), got, expected))
    expected_desc = {
        0x64A61D8: (0x18, 8, 0x141B610, 0x141B600), 0x64A6250: (0, 1, 0x14CEAC0, 0x14CEAA0),
        0x64A6278: (0x20, 8, 0x4DA1BA0, 0x4D9DB00), 0x649CAB0: (0, 1, 0x4D3F7F0, 0x1419DF0),
        0x649CAD8: (0x110, 8, 0x534B990, 0x534B800), 0x649A6F0: (8, 8, 0x14199B0, 0x14196D0),
        0x649C858: (0xF0, 8, 0x4719570, 0x47194F0), 0x649C880: (0x40, 8, 0x534B640, 0x534B5F0),
        0x649C768: (0x20, 1, 0x44EADE0, 0x44E7EC0), 0x649CB00: (0x14, 1, 0x14CE9F0, 0x14CE9E0),
    }
    for at, (size, align, visit, create) in expected_desc.items():
        row = descriptors["%#x" % at]
        if not ((int(row["size"], 16), row["align"], int(row["visit"], 16), int(row["create"], 16)) == \
            (size, align, visit, create)):
            raise AssertionError(hex(at))
    # 0x4d3f7f0 is the whole function: no byte written for a zero-sized key.
    if not (st.body(0x4D3F7F0) == (0x4D3F7FC, bytes.fromhex("31c0483b060f90c0c0e002c3"))):
        raise AssertionError()
    # The three leaf constructors are one body; the hasher starts from the BLAKE3 IV.
    shapes = {st.normalized(start) for start in LEAF_CREATES}
    if not (len(shapes) == 1):
        raise AssertionError()
    iv = bytes(st.img.blob[st.img.offset(0x457AE0):st.img.offset(0x457AE0) + 32])
    if not (iv == struct.pack("<8I", *R.BASE.IV)):
        raise AssertionError()
    return {"functions": functions, "descriptors": descriptors,
            "leaf_constructors": {"addresses": ["%#x" % a for a in LEAF_CREATES],
                                  "normalized_instructions": len(next(iter(shapes)))},
            "blake3_iv_at_0x457ae0": iv.hex(),
            "p_jump_table": st.jump_table(0x7D972C, 0x4719570),
            "slots": {"%#x" % k: "%#x" % v for k, v in SLOTS.items()},
            "glob_dat": {"%#x" % V.MEMCPY_SLOT: "memcpy"},
            "instructions": [["%#x" % va, text] for va, text in INSTRUCTIONS]}


def traversal_layouts(st):
    """Tree layouts and slot fits of the three visitors, from the traversal
    packet's records, re-checked against the iterators' instructions."""
    rows = json.loads((TRAVERSAL / "records.json").read_text())["tree"]
    out = {}
    for visitor, iterator in ((0x4DA1BA0, V.RECORDS_ITER), (0x4DA3220, V.SET32_ITER), (0x4DA1F60, V.SET20_ITER)):
        row = rows["%#x" % visitor]
        if not (int(row["tree_iterator"], 16) == iterator):
            raise AssertionError()
        layout = {k: int(v, 16) if isinstance(v, str) else v for k, v in row["layout"].items()}
        if not (E.iterator_layout(st.img, iterator) == layout):
            raise AssertionError(hex(iterator))
        out[visitor] = (layout, {k: int(v, 16) for k, v in row["slots"].items()})
    return out


def split_shape(count):
    if count <= E.Tree.CAPACITY:
        return count
    left = count // 2
    return [left, count - 1 - left]


SHAPES = {1: 1, 2: 2, 3: 3, 35: [11, 11, 11]}
INNERS = (V.EMPTY_RING, V.EMPTY_TREE)


def expect_ok(col, result, kept, label):
    if not (result == V.OK):
        raise AssertionError((label, result))
    if not (not col.leaks(kept)):
        raise AssertionError((label, col.leaks(kept)))


def handover_and_replay(col, layouts):
    layout, fit = layouts[0x4DA1BA0]
    if not ((fit["value_offset"], fit["value_size"], fit["key_size"]) == (0, V.RECORD_SIZE, 0)):
        raise AssertionError()
    runs = 0
    for count in R.COUNTS:
        variants = []
        for head in sorted({0, count // 2, count}):
            words, fill = V.ring_records(count, head, INNERS)
            slots = T.native_indices(count + 1, head, count)
            if not (slots == T.visit_indices(count + 1, head, count)):
                raise AssertionError()
            variants.append((words, fill, [V.RING + V.RECORD_SIZE * s for s in slots], None))
        if count:
            words, fill, tree = V.tree_records(SHAPES[count], layout, INNERS)
            values = [at + V.RECORD_SIZE * i for at, i in tree.order]
            variants.append((words, fill, values, [at + fit["key_offset"] for at, _ in tree.order]))
        else:
            variants.append((V.EMPTY_TREE, [], [], None))
        for words, fill, values, keys in variants:
            got = col.handover(words, fill)
            if not ([p for p, _ in got["values"]] == values):
                raise AssertionError()
            if not ([p for p, _ in got["keys"]] == (values if keys is None else keys)):
                raise AssertionError()
            if not ({d for _, d in got["keys"]} <= {0x649CAB0} and {d for _, d in got["values"]} <= {0x649CAD8}):
                raise AssertionError()
            if not ([(d, n) for _, d, n in got["extra"]] == [(0x649A6F0, count)]):
                raise AssertionError()
            result, tree, kept = col.replay(got)
            expect_ok(col, result, kept, ("replay", count))
            if not (tree == R.records_tree(count)):
                raise AssertionError(count)
            runs += 1
    return runs


def full_slot(col, layouts):
    layout, _ = layouts[0x4DA1BA0]
    runs = 0
    for name in R.NAMES:
        for count in R.COUNTS:
            words, fill = V.ring_records(count, count // 2, INNERS)
            arms = [(words, fill)]
            if count:
                twords, tfill, _ = V.tree_records(SHAPES[count], layout, INNERS[::-1])
                arms.append((twords, tfill))
            else:
                arms.append((V.EMPTY_TREE, []))
            for words, fill in arms:
                result, tree, kept = col.slot32(name, words, fill)
                expect_ok(col, result, kept, ("slot32", name, count))
                if not (tree == R.slot32_tree(name, count)):
                    raise AssertionError((name, count))
                runs += 1
    return runs


def set_image(keys, which, arm, layouts):
    """Words and fill for one set: ring (head 1 of capacity len + 2) or tree."""
    visitor = (0x4DA3220, 0x4DA1F60)[which]
    stride = (0x20, 0x14)[which]
    if arm == "ring":
        capacity, head = len(keys) + 2, 1
        base = V.SET_RINGS[which]
        fill = [(base + stride * ((head + i) % capacity), k) for i, k in enumerate(keys)]
        return (capacity, base, head, len(keys)), fill
    if not keys:
        return V.EMPTY_TREE, []
    layout, fit = layouts[visitor]
    tree = E.Tree(split_shape(len(keys)), layout)
    fill = tree.images() + [(at + fit["key_offset"] + fit["key_size"] * i, k)
                            for (at, i), k in zip(tree.order, keys)]
    return (E.TREE_TAG, tree.root, tree.height, tree.size), fill


def value_runs(col, layouts):
    runs = 0
    for n32, n20 in R.VALUE_CASES:
        keys32, keys20 = R.value_keys(n32, n20)
        for arms in (("ring", "ring"), ("tree", "ring"), ("ring", "tree")):
            w32, f32 = set_image(keys32, 0, arms[0], layouts)
            w20, f20 = set_image(keys20, 1, arms[1], layouts)
            result, tree, kept = col.value(w32, w20, f32 + f20)
            expect_ok(col, result, kept, ("value", n32, n20, arms))
            if not (tree == R.value_tree(keys32, keys20)):
                raise AssertionError((n32, n20, arms))
            runs += 1
    return runs


def expect_stop(fn, why):
    try:
        fn()
    except E.Stop as stop:
        if not (str(stop) == why):
            raise AssertionError((str(stop), why))
        return True
    raise AssertionError("expected stop: " + why)


def controls(col):
    out = {}

    def replay_one(tag=0x86, inner=V.EMPTY_RING):
        fill = [(V.RING, V.record_image(tag=tag, inner=inner))]
        return col.replay(col.handover((1, V.RING, 0, 1), fill))

    for tag in SOME_TAGS:
        expect_stop(lambda: replay_one(tag=tag), "P create (0x47194f0)")
    out["some_tags_reaching_P_create"] = ["%#x" % t for t in SOME_TAGS]
    entry = X.HEAP_BASE + 0x70000
    expect_stop(lambda: replay_one(inner=(1, entry, 0, 1)), "P create (0x47194f0)")
    out["nonempty_inner_ring_reaching_P_create"] = True
    none = [(V.RING, V.record_image())]
    some = [(V.RING, V.record_image(tag=0))]
    codes = {
        "record on leaf, 1, 3, 2 children": [col.call(V.RECORD, V.RING, s, none) for s in ("leaf", 1, 3, 2)],
        "Option None on leaf, 1, 2 children": [col.call(V.OPTION, V.RING, s, none) for s in ("leaf", 1, 2)],
        "Option Some on leaf, 0 children": [col.call(V.OPTION, V.RING, s, some) for s in ("leaf", 0)],
        "zero-sized visit on leaf, 0, 3 children": [col.call(V.ZST_VISIT, V.RING, s) for s in ("leaf", 0, 3)],
        "zero-width visit on leaf, 1, 0 children": [col.call(V.HSC_VISIT, V.RING, s) for s in ("leaf", 1, 0)],
        "u64 visit on leaf, 0 children": [col.call(V.U64_VISIT, V.RING, s) for s in ("leaf", 0)],
        "map value on leaf, 3 children": [col.call(V.VALUE, V.VALUE_IMAGE, s) for s in ("leaf", 3)],
    }
    expected = {
        "record on leaf, 1, 3, 2 children": [1, 3, 3, 4],
        "Option None on leaf, 1, 2 children": [1, 2, 4],
        "Option Some on leaf, 0 children": [1, 2],
        "zero-sized visit on leaf, 0, 3 children": [4, 0, 0],
        "zero-width visit on leaf, 1, 0 children": [1, 3, 4],
        "u64 visit on leaf, 0 children": [4, 0],
        "map value on leaf, 3 children": [1, 3],
    }
    if not (codes == expected):
        raise AssertionError(codes)
    out["result_codes"] = codes
    return out


def mutation_controls(st):
    out = {}
    for label, (patch, kind) in MUTATIONS.items():
        for va, value in patch.items():
            original = st.img.blob[st.img.offset(va)]
            if not (original == {0x532E652: 1, 0x532E647: 0x86}[va]):
                raise AssertionError(hex(va))
        col = V.Collector(st.img, patch)
        words, fill = V.ring_records(2, 1, INNERS)
        if kind == "tree":
            result, tree, _ = col.replay(col.handover(words, fill))
            if not (result == V.OK and tree != R.records_tree(2)):
                raise AssertionError()
            if not (tree[1][0][1] == R.q(2) * 2):
                raise AssertionError()
            out[label] = "option leaf LE64(2) x2; subtree differs from the oracle"
        else:
            expect_stop(lambda: col.replay(col.handover(words, fill)), "P create (0x47194f0)")
            out[label] = "None records reach P create"
    return out


def build():
    for path, pin in PINS.items():
        if not (sha((ROOT / path).read_bytes()) == pin):
            raise AssertionError(path)
    st = Static()
    if not (sha(st.img.blob) == SHA256):
        raise AssertionError()
    records = {"target": {"path": "artifacts/node/115/hl-node", "sha256": SHA256}, "pins": PINS}
    records.update(static_records(st))
    layouts = traversal_layouts(st)
    col = V.Collector(st.img)
    records["emulation"] = {
        "handover_replay_runs": handover_and_replay(col, layouts),
        "slot32_runs": full_slot(col, layouts),
        "value_runs": value_runs(col, layouts),
        "controls": controls(col),
        "mutations": mutation_controls(st),
        "interpreted_steps": col.m.steps,
    }
    if not (R.BASE.self_test() == 6):
        raise AssertionError()
    return records, R.oracle_lines()


def main():
    records, oracle = build()
    rec_text = json.dumps(records, indent=1, sort_keys=True) + "\n"
    oracle_text = "\n".join(oracle) + "\n"
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(rec_text)
        (HERE / "oracle.tsv").write_text(oracle_text)
    if not ((HERE / "records.json").read_text() == rec_text):
        raise AssertionError("records.json differs")
    if not ((HERE / "oracle.tsv").read_text() == oracle_text):
        raise AssertionError("oracle.tsv differs")
    emu = records["emulation"]
    print("PASS: node #115 SHA-256", SHA256)
    print("PASS: %d functions, %d descriptors, %d slots, %d instructions" % (
        len(records["functions"]), len(records["descriptors"]), len(records["slots"]), len(records["instructions"])))
    print("PASS: hand-over + runner replay %d, full slot 32 %d, map value %d runs equal the model" % (
        emu["handover_replay_runs"], emu["slot32_runs"], emu["value_runs"]))
    print("PASS: controls %d Some tags, non-empty inner map, %d result-code checks; %d mutations" % (
        len(emu["controls"]["some_tags_reaching_P_create"]),
        sum(len(v) for v in emu["controls"]["result_codes"].values()), len(emu["mutations"])))
    print("PASS: %d oracle lines reproduced" % len(oracle))


if __name__ == "__main__":
    main()
