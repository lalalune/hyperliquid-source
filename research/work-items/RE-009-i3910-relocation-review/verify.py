#!/usr/bin/env python3
"""Audit all original code fields in the pinned Storage registry, Linux #115 only."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct
import sys

import capstone
from capstone import x86
from provenance import (ARC, DISPLAY, GROUP, HERE, SHA, associate, bind, body, canonical,
                        integer, parsed, placed, read, require, sha, value)

sys.path.insert(0, str(Path("tools").resolve()))
from elf_index import sections
from fde_extents import eh_frame_records

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
NODE = Path("artifacts/node/115/hl-node")
REGISTRY = "research/byte-windows.json"


def registry_check(doc):
    index = json.loads(Path(REGISTRY).read_bytes())
    rows = {}
    for path in [REGISTRY] + index["shards"]:
        data = Path(path).read_bytes()
        if b'"storage"' not in data:
            continue
        for row in json.loads(data)["windows"]:
            if row["target"] == "node115" and row["component"] == "storage" and not row.get("dependency"):
                require(row["start"] not in rows, "duplicate registration")
                rows[row["start"]] = [row, path]
    require(len(rows) == len(doc["windows"]), "first-party Storage scope changed")
    for spec in doc["windows"]:
        row, path = rows[spec["start"]]
        require(sha(canonical(row)) == spec["registered_row_sha256"] and path == spec["registry_path"],
                "changed registration " + spec["id"])
        require(all(row[k] == spec[k] for k in ("id", "start", "end", "source", "evidence")) and
                row["target_body_sha256"] == spec["target_sha256"], "registry identity")
    require(sha(canonical([rows[a] for a in sorted(rows)])) == doc["scope_sha256"], "scope digest")


class Node:
    def __init__(self, data):
        require(sha(data) == SHA, "#115 digest")
        self.data = data
        all_sections = sections(data)
        self.sections = {r["name"]: r for r in all_sections if r["address"] and r["size"]}
        _, frames = eh_frame_records(data, all_sections)
        self.frames = defaultdict(list)
        for f in frames:
            self.frames[f["start"]].append(f["end"])
        self.dyn = {}
        strings = self.chunk(".dynstr")
        names = []
        for i, *_ in struct.iter_unpack("<IBBHQQ", self.chunk(".dynsym")):
            names.append(strings[i:strings.index(b"\0", i)].decode("ascii"))
        for table in (".rela.dyn", ".rela.plt"):
            for slot, info, add in struct.iter_unpack("<QQq", self.chunk(table)):
                kind = info & 0xFFFFFFFF
                require(slot not in self.dyn, "repeated dynamic relocation")
                self.dyn[slot] = (kind, add if kind == 8 else names[info >> 32])

    def chunk(self, name):
        sec = self.sections[name]
        return self.data[sec["offset"]:sec["offset"] + sec["size"]]

    def section(self, a, n=1):
        return next((k for k, s in self.sections.items()
                     if s["address"] <= a and a + n <= s["address"] + s["size"]), None)

    def read(self, a, n):
        sec = self.sections[self.section(a, n)]
        require(sec["type"] != 8, "unbacked data")
        off = sec["offset"] + a - sec["address"]
        return self.data[off:off+n]

    def resolve(self, ea, kind, operation):
        sec = self.section(ea)
        dest = {"effective": hex(ea), "section": sec}
        final = ea
        if kind == 9:
            require(sec == ".got" and self.section(ea, 8) == sec and ea % 8 == 0, "bad GOT slot")
            require(operation in ("call", "mov", "jmp"), "unexpected GOT instruction")
            rk, final = self.dyn[ea]
            require(rk in (6, 8), "unexpected GOT relocation")
            dest.update(dynamic=rk, slot=hex(ea))
        elif kind == 4:
            require(sec in (".plt", ".text") and operation in ("call", "jmp"), "bad PLT32")
            if sec == ".plt":
                code = self.read(ea, 6)
                require(code[:2] == b"\xff\x25", "PLT opcode")
                slot = ea + 6 + struct.unpack_from("<i", code, 2)[0]
                rk, final = self.dyn[slot]
                require(rk == 7 and self.section(slot, 8) == ".got.plt", "PLT slot")
                dest.update(dynamic=rk, slot=hex(slot))
        else:
            require(kind == 2 and sec in (".data", ".data.rel.ro", ".text", ".rodata"), "bad PC32")
        if isinstance(final, str):
            require(final, "unnamed import")
            dest["import"] = final
        else:
            target_section = self.section(final)
            require(target_section in (".text", ".rodata", ".data", ".data.rel.ro"), "unmapped referent")
            dest["final"] = hex(final)
            dest["final_section"] = target_section
            if target_section == ".text":
                dest["fde"] = self.frames.get(final, [])
                require(len(dest["fde"]) == 1, f"not a unique FDE entry {final:#x}")
            elif operation in ("call", "jmp"):
                raise ValueError("call into data")
        return dest


def decode(raw, start):
    """Collect every RIP disp32 and rel32, including locally resolved edges."""
    references, instructions, short = {}, set(), []
    cursor = start
    for instruction in MD.disasm(raw, start):
        i = instruction
        require(i.address == cursor, "decode coverage")
        cursor += i.size
        instructions.add(i.address)
        for op in i.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                # Capstone 5.0.7 reports disp_size=2 for 66 0f 6f/74 even
                # though the complete RIP-relative disp32 is decoded. Check
                # the actual ModRM, trailing four bytes and signed value.
                require(i.disp_offset == i.size - 4 and i.modrm_offset == i.disp_offset - 1
                        and i.modrm & 0xC7 == 5 and i.bytes[i.modrm_offset] == i.modrm
                        and struct.unpack_from("<i", i.bytes, i.disp_offset)[0] == op.mem.disp,
                        "RIP form or width")
                if i.disp_size != 4:
                    require(i.disp_size == 2 and i.size == 8 and i.bytes[:3] in
                            (b"\x66\x0f\x6f", b"\x66\x0f\x74"), "unexpected disp_size")
                references[i.address - start + i.disp_offset] = (i, "rip", cursor + op.mem.disp)
        if (i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL)) and (
                i.operands[0].type == x86.X86_OP_IMM):
            dest = i.operands[0].imm
            if i.imm_size == 4:
                require(i.imm_offset == i.size - 4, "rel32 suffix")
                references[i.address - start + i.imm_offset] = (i, "branch", dest)
            else:
                require(i.imm_size == 1, "short transfer width")
                short.append((i.address, dest))
    require(cursor == start + len(raw), "incomplete instruction decode")
    require(all(dest in instructions for _, dest in short), "nonlocal short branch")
    return references, instructions, short


def check_type(kind, cls, op, section):
    if kind == 4:
        require(cls == "branch" and op in ("call", "jmp"), "PLT32 must name rel32")
    elif kind == 9:
        require(cls == "rip" and section == ".got" and op in ("mov", "jmp", "call"), "bad GOTPCREL")
    else:
        require(kind == 2 and cls == "rip" and section != ".got", "unexpected PC32")


def reject(fn, *args):
    try:
        fn(*args)
    except (ValueError, KeyError):
        return
    raise ValueError("negative control accepted " + fn.__name__)


def check_raw(compiler, linked, n, covered):
    require(len(compiler) == len(linked) == n, "truncated extent")
    require(all(compiler[i] == linked[i] for i in range(n) if i not in covered), "changed non-field")


def check_peers(row, emitted, results, image):
    a = row["start"]
    if "symbols" in row:
        for z in value(row["symbols"]):
            if "offset" in z:
                r = results[z["offset"]]
            else:
                r, = [r for r in results.values() if integer(r["pc"]) == integer(z["site"])]
            if "site" in z:
                require(integer(z["site"]) == integer(r["pc"]), "reference instruction boundary")
            target = z.get("destination", z.get("target"))
            if target is not None:
                options = [integer(r.get(k)) for k in ("effective", "base", "final")]
                require(integer(target) in options, "reference destination")
            if z.get("iv"):
                require(image.read(integer(r["base"]), 32) == bytes.fromhex(z["iv"]), "constant anchor")
    if "peer" in row:
        require(emitted == body(row["companion"], len(emitted)), "alias source")
    if row["start"] == 0x38C2E00:
        snap = parsed("@/snapshot.json")[hex(a)]
        require(snap["compiler_sha256"] == sha(emitted), "alternate snapshot body")
        dest = {off: integer(results[off]["base"]) for off in (994, 1001)}
        for off in (994, 1001):
            anchor = snap["anchors"][str(off)]
            data = bytes.fromhex(anchor["raw"])
            refs = anchor["refs"]
            require(anchor["section"] == results[off]["alternate_symbol"] and
                    data == image.read(dest[off], len(data)), "snapshot Once data")
            if off == 994:
                require(len(data) == 40 and [r[:3] for r in refs] == [[24, 1, 0], [32, 1, 0]],
                        "Once method fields")
                for (i, _, _, name), tag, goal in zip(refs, ("call_once", "call_once_force"),
                                                       (0x1568980, 0x155FD80), strict=True):
                    require(tag in name and image.dyn[dest[off]+i] == (8, goal), "Once method")
            else:
                require(len(data) == 24 and len(refs) == 1 and refs[0][:2] == [0, 1],
                        "Once source Location")
                kind, path = image.dyn[dest[off]]
                name = anchor["file"].encode()
                require(kind == 8 and image.read(path, len(name)) == name and
                        struct.unpack_from("<QII", data, 8) == (len(name), 219, 20),
                        "Once source line or file")
    if row["fields"][0].startswith("@/"):
        bundle = parsed(row["fields"][0])[hex(a)]
        require(bundle["compiler_sha256"] == sha(emitted), "ET_REL capture")
        for key, raw in bundle.get("sections", {}).items():
            sec = bytes.fromhex(raw)
            require(image.read(integer(results[int(key)]["base"]), len(sec)) == sec, "section label")
        if "literal" in bundle:
            ea = integer(results[14]["effective"])
            old = bundle["literal"].encode()
            measured = image.read(ea, len(old))
            if "semantic_control" in row:
                other = parsed("@/"+row["semantic_control"])[hex(a)]
                require(other["body"] == bundle["body"] and old == b"x"*22 and old != measured
                        and measured == other["literal"].encode(), "literal negative control")
            else:
                require(measured == old, "literal anchor")
        if a == DISPLAY:
            for key, raw in bundle["literals"].items():
                b = bytes.fromhex(raw)
                require(image.read(integer(results[int(key)]["effective"]), len(b)) == b,
                        "ReaderError literal")


def corroborate(row, by_off):
    """Check other saved address columns too, including import and slot observations."""
    expected_pc = {integer(item["pc"]): i for i, item in by_off.items()}
    seen, count = set(), 0
    columns = {
        "base", "destination", "effective_address", "referent", "callee", "got", "child", "node",
        "indirect", "resolved", "placed_target", "target_va", "target", "symbol_va", "slot", "pc",
        "observed_target", "resolved_va", "rip_destination", "to", "dynamic",
    }
    for key in ("earlier", "fields", "symbols", "placement", "partial"):
        if key not in row:
            continue
        spec = row[key][:2]
        if canonical(spec) in seen:
            continue
        seen.add(canonical(spec))
        refs = value(spec)
        if not isinstance(refs, list):
            continue
        for src in refs:
            if not isinstance(src, dict):
                continue
            if "offset" in src:
                off = integer(src["offset"])
            elif "field" in src:
                off = integer(src["field"])
            elif "site" in src:
                off = expected_pc[integer(src["site"])]
            else:
                continue
            field = by_off[off]
            for col in sorted(columns & src.keys()):
                v = src[col]
                if v is None:
                    continue
                if col == "got" and isinstance(v, list):
                    label, v = v
                    require({"relative": 8, "glob": 6}[label] == field["dynamic"], "dynamic kind")
                if isinstance(v, list) and col == "target":
                    # The original label is a source-location triple.
                    continue
                if isinstance(v, str) and not v.startswith("0x"):
                    if v in ("location", "literal", "data", "table", "mode", "function", "fn", "Location", "vtable"):
                        continue
                    require(v == field.get("import"), "imported function mismatch")
                else:
                    v = integer(v)
                    if col in ("child", "dynamic", "callee", "indirect", "resolved", "referent", "node", "to", "got"):
                        allowed = ("base",) if field["section"] == ".plt" else ("final",)
                    elif col in ("base", "symbol_va", "slot"):
                        allowed = ("base",)
                    elif col == "pc":
                        allowed = ("pc",)
                    elif col in ("effective_address", "rip_destination", "observed_target"):
                        allowed = ("effective",)
                    else:
                        allowed = ("base", "effective")
                    require(v in [integer(field.get(k)) for k in allowed],
                            f"other {key}.{col} field at {off} disagrees with target {v}")
                count += 1
    return count


def ambiguity(fields, by_off, typed):
    seen = defaultdict(lambda: defaultdict(list))
    for i, kind, _, label in fields:
        # A slot and a direct reference do not share an address class.
        label = typed.get(i, label)
        if isinstance(label, list):
            label = tuple(label)
        seen[kind, label][by_off[i]["base"]].append(i)
    return [{"kind": k, "label": s, "bases": dict(sites)}
            for (k, s), sites in seen.items() if len(sites) > 1]


def test_permutation(raw, fields, start, bases, pair):
    i, j = pair
    altered = dict(bases)
    altered[i], altered[j] = bases[j], bases[i]
    other = placed(raw, fields, altered, start)
    normal = placed(raw, fields, bases, start)
    delta = [pos for pos, (c, d) in enumerate(zip(other, normal, strict=True)) if c != d]
    require(delta and set(delta) <= set(range(i, i+4)) | set(range(j, j+4)), "swap control")
    return {"offsets": pair, "differing_bytes": delta, "sha256": sha(other)}


def audit(row, image, controls):
    a, end = row["start"], row["end"]
    n = end - a
    # No node or placed code is an input to these operations.
    raw, fields, changes, typed = associate(row)
    refs = bind(row, fields)
    bases = {i: r[0] for i, r in refs.items()}
    linked = placed(raw, fields, bases, a)
    require(sha(linked) == row["target_sha256"], "placement hash")
    registered = body(row["source"], n)
    require(linked == registered, "registered source comparison")
    require(image.frames[a] == [end] and image.section(a, n) == ".text", "target extent")
    target = image.read(a, n)
    require(target == linked, "#115 raw comparison")
    decoded, instructions, short = decode(target, a)
    before, original_starts, original_short = decode(raw, a)
    require(set(before) == set(decoded) and original_starts == instructions and short == original_short,
            "compiler and target instruction partitions")
    local, self_calls = [], []
    for i, (ins, cls, goal) in decoded.items():
        if i not in bases:
            require(cls == "branch" and goal in instructions and before[i][2] == goal, "unreported field")
            if ins.mnemonic == "call":
                require(goal == a, "unreported non-self call")
                self_calls.append(i)
            else:
                local.append(i)
    require(self_calls == ([97, 209] if a in (0x2EE7A10, 0x3D8FC80) else []), "assembler call set")
    masks = {i+j for i in bases for j in range(4)}
    require(len(masks) == 4*len(fields), "overlap")
    check_raw(raw, target, n, masks)
    by_off = {}
    for offset, kind, addend, label in fields:
        ins, cls, ea = decoded[offset]
        compiler_ins = before[offset][0]
        require(compiler_ins.mnemonic == ins.mnemonic and compiler_ins.size == ins.size,
                "compiler opcode")
        require(ea == ins.address + ins.size + struct.unpack_from("<i", target, offset)[0], "decoded EA")
        base, basis, replay = refs[offset]
        require(a + offset + 4 == ins.address + ins.size, "end-relative operand")
        require(ea == base + addend + 4, "base plus addend")
        require(image.section(base) == image.section(ea), "base and effective section")
        dest = image.resolve(ea, kind, ins.mnemonic)
        check_type(kind, cls, ins.mnemonic, dest["section"])
        if dest.get("import"):
            require(label == dest["import"], "import symbol mismatch " + label + " / " + dest["import"])
        if a == DISPLAY and kind == 9:
            require(dest["final"] == "0x1680500", "fmt writer")
        item = dict(window=hex(a), offset=offset, kind=kind, addend=addend, symbol=label,
                    pc=hex(ins.address), op=ins.mnemonic, size=ins.size, operand=cls, base=hex(base),
                    disp32=ea-ins.address-ins.size, **dest, basis=basis)
        if cls == "rip" and ins.disp_size != 4:
            item["capstone_disp_size"] = ins.disp_size
        if offset in changes:
            item["correction"] = changes[offset]
        if offset in typed:
            item["alternate_symbol"] = typed[offset]
        if replay:
            item["replayed"] = replay
        by_off[offset] = item
        # Each raised error is checked against the real field class.
        reject(check_type, {9: 2, 4: 9, 2: 4}[kind], cls, ins.mnemonic, dest["section"])
        require(offset+1 not in decoded, "shifted field retained")
        wrong = struct.pack("<i", base + 1 + addend - a - offset)
        require(target[offset:offset+4] != wrong, "wrong-base control")
        require(raw[offset:offset+4] != target[offset:offset+4], "omitted field control")
        controls["wrong_kind"] += 1
        controls["shifted_offset"] += 1
        controls["changed_base"] += 1
        controls["missing_operand"] += 1
        if kind == 9:
            reject(image.resolve, ea+1, kind, ins.mnemonic)
            controls["unaligned_got"] += 1
    check_peers(row, raw, by_off, image)
    reject(check_raw, raw[:-1], target, n, masks)
    reject(check_raw, bytes([raw[0]^1]) + raw[1:], target, n, masks)
    controls["truncation"] += 1
    controls["opcode"] += 1
    controls["flipped_linked_bytes"] += check_flips(linked, target)
    swaps = []
    for pair in {DISPLAY: [(96, 204)], GROUP: [(39, 60), (280, 295)]}.get(a, []):
        swaps.append(test_permutation(raw, fields, a, bases, pair))
        controls["swapped_alias"] += 1
    window = dict(id=row["id"], start=hex(a), end=hex(end), bytes=n, compiler_sha256=sha(raw),
                  placed_sha256=sha(linked), target_sha256=sha(target), fields=len(fields),
                  compiler_equal=sum(u == v for u, v in zip(raw, target, strict=True)),
                  outside_fields=n-len(masks), instructions=len(instructions), branches8=len(short),
                  local_branches32=local, assembler_self_calls=self_calls, corrections=len(changes),
                  checked_reference_columns=corroborate(row, by_off),
                  basis=dict(Counter(v["basis"] for v in by_off.values())),
                  repeated_labels=ambiguity(fields, by_off, {}))
    if typed:
        window["alternate_repeated_labels"] = ambiguity(fields, by_off, typed)
        require(not window["alternate_repeated_labels"], "alternate model still aliases")
    if a in (0x2EE7A10, 0x3D8FC80, 0x277FC00):
        window["alternate_record"] = record_control(a, raw, fields, bases, linked)
    if a == 0x38C2E00:
        require(by_off[994]["symbol"] == by_off[1001]["symbol"] == ".data.rel.ro..Lanon",
                "expected a normalized literal stem")
        # The original name suffixes were erased by the historical
        # exporter. Validate the different objects without inventing IDs.
        cells = parsed("@/predictions.json")["predictions"][hex(ARC)]["roles"]
        require(bases[994] == cells["vtable"] and bases[1001] == cells["location"],
                "normalized names no longer distinguishable by content")
        window["normalized_roles"] = {994: "Once vtable", 1001: "Once source location"}
    if swaps:
        window["negative_swaps"] = swaps
    return window, list(by_off.values())


def check_flips(linked, target):
    mutated = bytearray(linked)
    for i in range(len(mutated)):
        mutated[i] ^= 1
        require(mutated != target, "changed linked byte accepted")
        mutated[i] ^= 1
    return len(mutated)


def record_control(a, raw, fields, bases, linked):
    """A different compilation unit emits two PLT32s for the local recursion."""
    q = parsed("research/work-items/RE-009-i3910-snapshot-reference/compiler.json")
    name = "body" if a == 0x277FC00 else "record"
    unit = q[name]
    alt = [[f["offset"], f["kind"], f["addend"], f["name"]] for f in unit["fields"]]
    source = bytes.fromhex(unit["raw"])
    require(len(alt) == 11 and len(source) == 297 and
            all(source[i:i+4] == bytes(4) for i, *_ in alt), "record object")
    own = {i: (kind, addend) for i, kind, addend, _ in fields}
    addresses = dict(bases)
    extra = []
    for i, kind, addend, label in alt:
        if i in (97, 209):
            require(label == q["record"]["symbol"] and (kind, addend) == (4, -4),
                    "recursive symbol")
        if i in own:
            require((kind, addend) == own[i], "record common fields")
        else:
            require(i in (97, 209) and name == "record", "unexpected extra field")
            addresses[i] = a
            extra.append(dict(offset=i, kind=kind, addend=addend, symbol=label, base=hex(a),
                              disp32=addend-i))
    require(placed(source, [r for r in alt if r[0] not in own], addresses, a) == raw,
            "assembler self calls")
    require(placed(source, alt, addresses, a) == linked, "independent eleven-field record")
    return dict(unit=name, fields=11, compiler_sha256=sha(source), extra=extra)


def controls_dyn(image, result):
    # Corrupt one dynamic table entry of each observed class, then restore
    # the local parsed record. The original image stays read-only.
    classes = set()
    for row in result:
        kind = row.get("dynamic")
        if not kind or kind in classes:
            continue
        slot = integer(row["slot"])
        saved = image.dyn[slot]
        try:
            image.dyn[slot] = (0, saved[1])
            reject(image.resolve, integer(row["effective"]), row["kind"], row["op"])
            classes.add(kind)
        finally:
            image.dyn[slot] = saved
    require(classes == {6, 7, 8}, "dynamic classes")
    return len(classes)


def tally(records, key):
    return dict(sorted(Counter(str(r[key]) for r in records if key in r).items()))


def run(check_registry):
    doc = parsed("@/inputs.json")
    require(doc["node115_sha256"] == SHA and parsed("@/predictions.json")["node115_sha256"] == SHA,
            "wrong release")
    for name, digest in doc["files"].items():
        require(sha(read(name)) == digest, "evidence changed " + name)
    if check_registry:
        registry_check(doc)
    print("Linux x86-64 #115", SHA, "Capstone", capstone.__version__)
    print("frozen evidence files", len(doc["files"]), "scope", doc["scope_sha256"],
          "live registry checked" if check_registry else "frozen rows")
    image = Node(NODE.read_bytes())
    windows, fields = [], []
    controls = Counter()
    prev = 0
    for spec in doc["windows"]:
        require(prev <= spec["start"] < spec["end"], "window order and disjointness")
        prev = spec["end"]
        try:
            record, rows = audit(spec, image, controls)
        except Exception as exc:
            raise ValueError(f'{spec["id"]}: {exc}') from exc
        fields.extend(rows)
        windows.append(record)
    controls["dynamic_kind"] = controls_dyn(image, fields)
    total = lambda key: sum(w[key] for w in windows)
    total_offsets = lambda key: sum(len(w[key]) for w in windows)
    changes = Counter()
    for r in fields:
        if "correction" in r:
            c = r["correction"]
            if c["source"] == "linked":
                changes["linked_section_addend"] += 1
            elif c["prior"][0] != r["kind"]:
                require(c["prior"] == [2, -4] and r["kind"] == 9, "coarse type")
                changes["PC32_to_GOTPCREL"] += 1
            else:
                require(c["prior"][1] == -4 and r["addend"] == 20, "coarse addend")
                changes["minus4_to_plus20"] += 1
    sums = dict(node115_sha256=SHA, scope_sha256=doc["scope_sha256"], windows=len(windows),
                bytes=total("bytes"), unlinked_equal=total("compiler_equal"),
                outside_fields=total("outside_fields"), placed_equal=total("bytes"),
                instructions=total("instructions"), short_branches=total("branches8"),
                checked_reference_columns=total("checked_reference_columns"),
                local_branches32=total_offsets("local_branches32"),
                assembler_self_calls=total_offsets("assembler_self_calls"),
                zero_field_windows=sum(not w["fields"] for w in windows),
                fields=len(fields), field_bytes=4*len(fields), kinds=tally(fields, "kind"),
                addends=tally(fields, "addend"), operations=tally(fields, "op"),
                sections=tally(fields, "section"), dynamic=tally(fields, "dynamic"),
                imported=tally(fields, "import"), final_sections=tally(fields, "final_section"),
                prior_basis=tally(fields, "basis"), replays=tally(fields, "replayed"),
                previously_observed_replayed=sum(f["basis"] == "observed" and "replayed" in f for f in fields),
                capstone_width_notes=len([f for f in fields if "capstone_disp_size" in f]),
                original_alias_groups=total_offsets("repeated_labels"),
                original_alias_windows=sum(bool(w["repeated_labels"]) for w in windows),
                fresh_windows=sum(w["fields"][0].startswith("@/") for w in doc["windows"]),
                fresh_fields=sum(w["field_count"] for w in doc["windows"] if w["fields"][0].startswith("@/")),
                fresh_alternate_snapshot_fields=len(parsed("@/snapshot.json")["0x38c2e00"]["fields"]),
                alias_windows_with_distinct_alternates=sum(
                    bool(w["repeated_labels"]) and w.get("alternate_repeated_labels") == [] for w in windows),
                legacy_differences=dict(changes), controls=dict(controls))
    require((len(windows), total("bytes"), len(fields), total("outside_fields")) ==
            (143, 116420, 3268, 103348), "frozen scope count")
    require(sums["previously_observed_replayed"] == sums["prior_basis"]["observed"] == 17, "empirical fields")
    require(sums["alias_windows_with_distinct_alternates"] == sums["original_alias_windows"] == 9,
            "multiple-base scope")
    require(changes == {"linked_section_addend": 12, "PC32_to_GOTPCREL": 54,
                        "minus4_to_plus20": 2}, "historical disagreements")
    print(f'windows {len(windows)} bytes {total("bytes")} outside fields {total("outside_fields")}',
          "compiler equal", total("compiler_equal"), "placed equal", sums["placed_equal"])
    print("original fields", len(fields), "kinds", sums["kinds"], "destinations", sums["sections"])
    print("dynamic relocations", sums["dynamic"], "imports", sums["imported"])
    print("prior placement bases", sums["prior_basis"], "joint replays", sums["replays"])
    print("prior disagreements", dict(changes), "repeated labels", sums["original_alias_groups"])
    print("negative controls", dict(controls))
    return {"windows.json": json.dumps(windows, indent=2, sort_keys=True) + "\n",
            "fields.jsonl": "".join(canonical(f).decode() + "\n" for f in fields),
            "summary.json": json.dumps(sums, indent=2, sort_keys=True) + "\n"}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--registry", action="store_true", help="require the exact live registry snapshot")
    p.add_argument("--record", action="store_true", help="regenerate this packet's comparison reports")
    args = p.parse_args()
    for output, contents in run(args.registry).items():
        target = HERE / output
        if args.record:
            target.write_text(contents, encoding="utf-8")
        require(target.read_text(encoding="utf-8") == contents, "comparison report " + output)
        print(output, sha(contents.encode()))
    print("PASS static field audit, no component gate change")
