"""Place the compiler's fields from disjoint #115 evidence.

The input image has already had the held-out spans overwritten. There is no
branch rewriting, instruction substitution or register normalization.
"""
from collections import Counter, defaultdict
import struct

import capstone as cs
from capstone import x86

from elf_records import check, i32, location, only


def instructions(blob):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    code = list(decoder.disasm(blob, 0))
    check(sum(i.size for i in code) == len(blob), "complete x86-64 decode")
    return code


def operand_offsets(blob):
    out = {}
    for ins in instructions(blob):
        if any(op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP for op in ins.operands):
            # Capstone 5.0.7 reports disp_size=2 on 66 0f 74 /r. Verify
            # the ModRM and actual trailing disp32 including signed value.
            check(ins.modrm & 0xc7 == 5 and ins.size - ins.disp_offset == 4 and
                  i32(ins.bytes, ins.disp_offset) == ins.disp, "RIP disp32")
            pos = ins.address + ins.disp_offset
        elif ins.id == x86.X86_INS_CALL and ins.operands[0].type == x86.X86_OP_IMM:
            check(ins.imm_size == 4, "call field width")
            pos = ins.address + ins.imm_offset
        else:
            if ins.group(cs.CS_GRP_JUMP):
                check(ins.operands[0].type == x86.X86_OP_IMM and
                      0 <= ins.operands[0].imm < len(blob), "external or indirect jump")
            continue
        check(pos + 4 == ins.address + ins.size and pos not in out, "field end")
        out[pos] = ins
    return out


def effective(blob, va, pos):
    return va + pos + 4 + i32(blob, pos)


def witness(img, function, off, mnemonic):
    """Decode a separate producer from its FDE start to the witness."""
    size = i32(img.frame(img.frames[function]), 12)
    ins = only(i for i in instructions(img.read(function, size)) if i.address == off)
    check(ins.mnemonic == mnemonic and ins.disp_size == 4 and
          any(op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP for op in ins.operands),
          "disjoint xref")
    return function + off + ins.size + ins.disp


def find_helpers(img, functions):
    # Group only by actual FDE size. No reuse of the callback's destinations.
    sizes = defaultdict(list)
    for fn, addr in img.frames.items():
        head = img.read(addr+8, 8)
        check(addr + 8 + i32(head, 0) == fn, "FDE address")
        sizes[i32(head, 4)].append(fn)
    results = {}
    for key, fn in functions.items():
        blob = bytes.fromhex(fn["text"])
        offsets = [r["offset"] for r in fn["fields"]]
        check(all(r["kind"] in (2, 4, 9) for r in fn["fields"]), "helper RELA kind")
        mask = {p + j for p in offsets for j in range(4)}
        check(len(mask) == 4 * len(offsets) and all(0 <= i < len(blob) for i in mask), "helper fields")

        def same(candidate):
            return all(x == y or i in mask for i, (x, y) in enumerate(zip(blob, candidate, strict=True)))

        matches = [p for p in sizes[len(blob)] if same(img.read(p, len(blob)))]
        check(matches, ("no helper", key))
        results[key] = dict(size=len(blob), fields=offsets, candidates=matches,
                            non_field_bytes=len(blob)-len(mask))
    return results


def choose_code(img, row, start):
    helpers = find_helpers(img, row["functions"])
    got = img.sections[".got"]
    slots = defaultdict(list)
    for p, (ty, val, _) in img.dynamic.items():
        if ty == 8 and got["sh_addr"] <= p < got["sh_addr"] + got["sh_size"]:
            slots[val].append(p)
    funcs, bases = {}, {}
    for role, desc in helpers.items():
        candidates = desc["candidates"]
        if role in ("trim", "args_drop", "simd_mask"):
            # Tie-break among copies by proximity, before consulting the
            # linked callback. This is a layout hypothesis, not a Rust rule.
            dst = min(candidates, key=lambda p: abs(p - start))
            check(sum(abs(v-start) == abs(dst-start) for v in candidates) == 1, "equidistant copies")
            rule = "nearest equal body"
        elif role in ("string_display", "str_display"):
            ref = {"string_display": (0x1568b20, 0x2a), "str_display": (0x1564b30, 0x122)}[role]
            dst = witness(img, *ref, "lea")
            rule = "formatter loaded at " + hex(sum(ref))
        elif role in ("personality", "formatter_pad"):
            dst = only(candidates)
            rule = "unique matching body"
        else:
            dst, slot = only((c, p) for c in candidates for p in slots[c])
            bases[role] = slot
            rule = "unique GOT entry for matching body"
        check(dst in candidates, (role, "xref does not select compiler body"))
        funcs[role] = dst
        desc.update(selected=dst, rule=rule)
    for role in ("trim", "args_drop", "simd_mask", "string_display", "str_display"):
        bases[role] = funcs[role]
    # Three allocator references in the already matched 331-byte executable
    # name callback. Offsets point at whole calls, not at immediate fields.
    bases["sdallocx"] = witness(img, 0x15689d0, 206, "call")
    bases["malloc"] = witness(img, 0x15689d0, 263, "call")
    check(witness(img, 0x15689d0, 317, "call") == bases["sdallocx"], "cleanup sized free")
    for role, n in (("malloc", 194), ("sdallocx", 165)):
        ty, ptr, _ = img.dynamic[bases[role]]
        check(ty == 8 and i32(img.frame(img.frames[ptr]), 12) == n, "allocator target")
        funcs[role] = ptr
    bases["memcpy"] = only(p for p, (k, _, sym) in img.dynamic.items() if (k, sym) == (6, "memcpy"))
    bases["resume"], funcs["resume_got"] = img.plt_slot("_Unwind_Resume")
    return helpers, funcs, bases


def choose_data(img, payloads):
    ro = img.sections[".rodata"]
    data = ro.data()
    base = ro["sh_addr"]
    addresses = {}
    def unique(literal):
        p = data.find(literal)
        check(p != -1 and data.find(literal, p + 1) == -1, "rodata anchor")
        return base + p

    # The compiler's own data objects fill three gaps between different
    # strings, all outside the excluded data ranges. String-pool placement
    # and object order are build-specific hypotheses.
    def gap(left, keys, right):
        cursor = unique(left) + len(left)
        for key in keys:
            addresses[key] = cursor
            cursor += len(bytes.fromhex(payloads[key]))
        check(cursor == unique(right), "literal extent")

    gap(b"eth_chain_to_rpc_provider_to_keysa Display implementation returned an error unexpectedly",
        ("needle", "assert_text"), b"debugreleaserun-client")
    gap(b"InvalidSecretKeyclient tx closed", ("vector_47", "vector_109"), b"highest_precompiuser_to_multi_si")
    check(addresses["vector_47"] % 16 == 0, "SIMD alignment")
    source = bytes.fromhex(payloads["source_file"])
    addresses["source_file"] = unique(b"base/src/lu.rs\0") - len(source)
    left = b"n_occurrences=\xc0\x01\n\0"
    check(img.read(addresses["source_file"]-len(left), len(left)) == left, "preceding template")

    # A five-byte format template occurs at multiple offsets. Use a separate
    # lea of this template, then check its full compiler payload.
    addresses["format"] = witness(img, 0x1636460, 0x3d3, "lea")
    fmt = bytes.fromhex(payloads["format"])
    check(img.read(addresses["format"], len(fmt)) == fmt, "format template")
    for key in ("assert_location", "slice_location", "memchr_132", "memchr_160"):
        expect = payloads[key]
        path = expect["file"].encode()
        if key.endswith("_location"):
            check(path + b"\0" == source, "Location file")
            file_va = addresses["source_file"]
        else:
            file_va = unique(path)
        tail = struct.pack("<QII", len(path), expect["line"], expect["column"])
        addr = only(q for q, (kind, ptr, _) in img.dynamic.items()
                    if (kind, ptr) == (8, file_va) and img.read(q+8, 16) == tail)
        if not key.endswith("_location"):
            check(location(img, addr) == expect, ("Location", key))
        addresses[key] = addr
    return addresses


def verify_children(img, row, helpers, funcs, bases):
    edges = {}
    for role in ("args_drop", "string_display", "str_display", "trim", "memrchr"):
        fn = funcs[role]
        body = img.read(fn, helpers[role]["size"])
        values = [effective(body, fn, pos) for pos in helpers[role]["fields"]]
        if role == "args_drop":
            check(values == [bases["sdallocx"]] * 2, "iterator destructor")
        elif role == "memrchr":
            check(values == [bases[k] for k in ("memchr_160", "slice_index_fail",
                                                "memchr_132", "slice_index_fail")], "memrchr references")
        elif role == "trim":
            check(len(values) == 2 and values[0] == values[1], "trim slots")
            ty, ptr, _ = img.dynamic[values[0]]
            check(ty == 8 and img.read(ptr, 256).hex() == row["payloads"]["whitespace"], "Unicode map")
            edges["whitespace_map"] = ptr
        else:
            check(img.dynamic[only(values)][:2] == (8, funcs["formatter_pad"]), "Display pad thunk")
        edges[role] = values
    return edges


def place_body(row, start, bases):
    buf = bytearray.fromhex(row["object_hex"])
    operands = operand_offsets(bytes(buf))
    refs = row["references"]
    check(list(operands) == [r["offset"] for r in refs] == row["field_offsets"], "incomplete RELAs")
    check(Counter(r["kind"] for r in refs) == {2: 21, 4: 10, 9: 23}, "RELA counts")
    fields = []
    for ref in refs:
        role, pos, kind = ref["role"], ref["offset"], ref["kind"]
        ins = operands[pos]
        check(i32(buf, pos) == 0 and ref["addend"] == (-3 if role == "needle" else -4),
              "RELA addend or placeholder")
        check((kind == 4) == bool(ins.imm_size) and (kind == 2 or ins.mnemonic in ("call", "mov")),
              "instruction form")
        # PC32, PLT32 and GOTPCREL. The role maps to S, L or GOT(S).
        disp = bases[role] + ref["addend"] - (start + pos)
        struct.pack_into("<i", buf, pos, disp)
        fields.append(dict(ref, base_va=bases[role], displacement=disp,
                           destination=effective(buf, start, pos)))
    return bytes(buf), fields
