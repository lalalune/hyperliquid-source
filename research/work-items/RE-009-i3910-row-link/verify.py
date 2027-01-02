"""Static, blinded placement of the six archive drops and projection for RE-009."""
import argparse
from collections import Counter
import json
import struct
from unittest.mock import patch

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP, X86_OP_MEM

import bindings
import layout
from extract import HERE, require, sha, word
from layout import PAIR, PROJECTION, READER, ROLES, ROW, SHA, VECTOR, WRITER, read


def matches(b, c):
    require(len(b) == len(c), "length")
    return sum(x == y for x, y in zip(b, c))


def check_region(addr, raw, placed):
    target = read(addr, len(placed))
    require(placed == target and placed[:-1] != target and placed != read(addr+1, len(placed)),
            "placement or boundaries")
    for i in range(len(placed)):
        bad = bytearray(placed)
        bad[i] ^= 1
        require(bad != target, "accepted bit flip")
    return dict(size=len(placed), raw_sha256=sha(raw), placed_sha256=sha(placed),
                target_sha256=sha(target), raw_equal=matches(raw, target),
                placed_equal=matches(placed, target))


def code_check(start, body, fields):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    insn = list(cs.disasm(body, start))
    require(sum(i.size for i in insn) == len(body), "partial disassembly")
    disp = {}
    for i in insn:
        if i.disp_size == 4 and any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP
                                    for o in i.operands):
            disp[i.address+i.disp_offset-start] = 9
        if i.mnemonic == "call" and i.imm_size == 4:
            disp[i.address+i.imm_offset-start] = 4
    require(disp == {f["offset"]: f["type"] for f in fields}, "reference coverage")
    for f in fields:
        off = f["offset"]
        require(start+off+4+word(body, off) == f["destination"], "displacement")
        wrong = bytearray(body)
        struct.pack_into("<i", wrong, off, word(body, off)+1)
        require(wrong != read(start, len(body)), "accepted shifted binding")
    indirect = [i for i in insn if i.mnemonic == "call" and not i.imm_size and i.disp_size != 4]
    call, = indirect
    if start == PROJECTION:
        require(call.address-start == 0x76 and call.op_str == "r12" and any(
            i.address-start == 0x50 and i.mnemonic == "mov" and i.op_str.startswith("r12,")
            for i in insn) and fields[0]["role"] == "memmove", "mapped indirect call")
    else:
        require(call.op_str == "qword ptr [rax + 0x20]", "payload dispatch offset")
    return {i.address-start for i in insn}, call.address-start


def call_sites(table, extent, starts):
    require(table[:2] == b"\xff\x9b" and table[2] < 128 and table[3] == 1
            and table[4] < 128, "exception encoding")
    p = 5
    limit = p+table[4]
    types = 3+table[2]
    require(limit+2 <= types < len(table) and table[limit:limit+2] == b"\x7f\0"
            and not any(table[limit+2:]), "negative filter and padding")

    def uleb():
        nonlocal p
        val = shift = 0
        while True:
            require(p < limit and shift < 32, "bad call-site value")
            b = table[p]
            p += 1
            val |= (b & 127) << shift
            if b < 128:
                return val
            shift += 7

    rows = []
    end = 0
    while p < limit:
        a, size, landing, action = (uleb() for _ in range(4))
        require(end <= a and a+size <= extent and action in (0, 1)
                and (not landing or landing in starts), "call-site range or landing")
        end = a+size
        rows.append([a, size, landing, action])
    require(p == limit and any(r[2] for r in rows), "landing pad")
    return rows


def blind(inputs):
    # First obtain the data ranges to hide from the search index and outside
    # neighbors. Repeat the complete derivation with data access guards active.
    plan = layout.exceptions(inputs)
    first = None
    for fill in (0xcc, 0x00):
        get, text, regions = layout.withheld(inputs, plan, fill)
        with patch.object(layout, "read", get), patch.object(layout.prior, "read", get):
            require(layout.exceptions(inputs) == plan, "non-disjoint exception prediction")
            for a, b in regions:
                if layout.TEXT <= a < layout.TEXT+layout.SIZE:
                    require(get(a, b-a) == bytes([fill])*(b-a), "unhidden code")
                    continue
                try:
                    get(b-1, 1)
                except ValueError as e:
                    require(str(e) == "subject data access", "unguarded data read")
                else:
                    raise ValueError("guard read did not fail")
            prediction = bindings.predict(inputs, get, text)
        if first is not None:
            require(first == prediction, "depends on replacement bytes")
        first = prediction
        del get, text
    predictions, evidence = first
    evidence["withheld"] = regions
    return plan, predictions, evidence


def controls(inputs, predictions, evidence):
    """Wrong code generation and wrong-family placements must both be observable."""
    alt = inputs["negative"]
    target = read(PROJECTION, 514)
    b = bytes.fromhex(alt["body"])
    offsets = {f[0]+j for f in alt["fields"] for j in range(4)}
    changed = [i for i in range(len(b)) if i not in offsets and b[i] != target[i]]
    require(len(offsets) == 48 and matches(b, target) == 350 and len(changed) == 119,
            "8-CGU projection negative")
    choices = evidence["assignments"]
    roles = choices[hex(PROJECTION)]
    wrong = {}
    for owner, via in [
        (READER, choices[hex(ROW)]),
        (ROW, choices[hex(READER)]),
        (PAIR, choices[hex(ROW)]),
        (WRITER, dict(choices[hex(WRITER)], block=evidence["control_families"]["0x3fbb420"]["block"])),
        (PROJECTION, dict(roles, row=roles["other"])),
    ]:
        code, _ = bindings.place(inputs, owner, via, evidence["runtime"])
        right = predictions[owner][0]
        require(right != code and code != read(owner, len(code)), "wrong family")
        wrong[hex(owner)] = len(code)-matches(code, right)
    others = {}
    for item in evidence["candidates"]["item"]:
        if item == choices[hex(VECTOR)]["item"]:
            continue
        via = dict(choices[hex(VECTOR)], item=item)
        code, _ = bindings.place(inputs, VECTOR, via, evidence["runtime"])
        require(code != read(VECTOR, len(code)), "accepted system peer")
        others[hex(item)] = len(code)-matches(code, predictions[VECTOR][0])
    require(len(others) == 3, "system peer count")
    return dict(projection_8cgu=dict(raw_equal=350, outside_difference_offsets=changed),
                wrong_family_differences=wrong, wrong_item_differences=others)


def run(inputs):
    plan, predictions, evidence = blind(inputs)
    print("node115", SHA)
    print("guards PASS", len(evidence["withheld"]), "ranges with both 0xcc and 0x00 text fills")
    print("controls", len(evidence["control_families"]), "outside owners,",
          len(evidence["candidates"]["item"]), "system item candidates,",
          len(evidence["unused"]["item"]), "without surviving use")
    code, unwind = bytearray(), bytearray()
    rows, data_rows = [], []
    totals = Counter()
    cie_checks = []
    for a, name in ROLES.items():
        result, fields = predictions[a]
        obj, meta = inputs[name], plan[a]
        raw = bytes.fromhex(obj["body"])
        metrics = check_region(a, raw, result)
        starts, indirect = code_check(a, result, fields)
        outside = len(raw)-4*len(fields)
        row = dict(start=a, end=a+len(result), object_key=name, source_offset=len(code),
                   **metrics, unmasked_equal=outside, fields=fields, residual=[],
                   neighbor_addresses=meta["bounds"], preceding_lsdas=meta["preceding"],
                   fde=meta["fde"][0], lsda=meta["lsda"][0])
        row["indirect_call"] = dict(offset=indirect, source="memmove" if a == PROJECTION
                                    else "payload vtable +32, instance unknown")
        rows.append(row)
        code.extend(result)
        totals.update(text=len(result), raw_equal=metrics["raw_equal"], fields=len(fields),
                      outside_fields=outside)
        for key, section in (("fde", ".eh_frame"), ("lsda", ".gcc_except_table")):
            addr, b = meta[key]
            metrics_data = check_region(addr, bytes.fromhex(obj[key]), b)
            record = dict(section=section, owner=a, address=addr,
                          source_offset=len(unwind), **metrics_data)
            if key == "lsda":
                record["call_sites"] = call_sites(b, len(result), starts)
                totals.update(call_sites=len(record["call_sites"]))
            else:
                require(addr+8+word(b, 8) == a and word(b, 12) == len(result)
                        and addr+4-word(b, 4) == meta["cie"]
                        and addr+17+word(b, 17) == meta["lsda"][0], "unwind range")
            totals.update({key: len(b), key+"_raw_equal": metrics_data["raw_equal"]})
            data_rows.append(record)
            unwind.extend(b)
        baseline = bytes.fromhex(obj["cie"])
        cie = bytearray(baseline)
        slot = evidence["runtime"]["rust_eh_personality"]["slot"]
        require(not word(cie, 19) and cie[9:14] == b"zPLR\0" and cie[18] == 0x9b
                and cie[23:25] == b"\x1b\x1b", "CIE encoding")
        struct.pack_into("<i", cie, 19, slot-meta["cie"]-19)
        cie_checks.append(dict(address=meta["cie"], **check_region(meta["cie"], baseline, cie)))
        print(hex(a), name, "raw", metrics["raw_equal"], "placed", len(result), "of", len(result),
              "fields", len(fields), "FDE", hex(row["fde"]), len(meta["fde"][1]),
              "LSDA", hex(row["lsda"]), len(meta["lsda"][1]))
    require(all(c == cie_checks[0] for c in cie_checks), "CIE mismatch")
    errors = controls(inputs, predictions, evidence)
    require(len(code) == 3653 and len(unwind) == 988 and totals["fields"] == 117, "totals")
    print("controls PASS bit flip at every byte, displacement +1, truncation, start +1,",
          "wrong roles, other items, 8-CGU projection with 119 non-field differences")
    print("PASS", dict(totals), "residual fields 0, shared CIE checked separately")
    print("placed.bin", sha(code))
    print("unwind.bin", sha(unwind))
    return dict(target_sha256=SHA, records=rows, unwind_records=data_rows,
                shared_cie=cie_checks[0], totals=totals, controls=errors, evidence=evidence), code, unwind


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    report, placed, frames = run(layout.input_sections())
    report["objects_sha256"] = sha((HERE/"objects.json").read_bytes())
    doc = (json.dumps(report, indent=2)+"\n").encode()
    for name, b in (("placed.bin", placed), ("unwind.bin", frames), ("records.json", doc)):
        path = HERE/name
        if args.record:
            path.write_bytes(b)
        require(path.read_bytes() == b, "stale evidence "+name)
    print("records.json", sha(doc))
