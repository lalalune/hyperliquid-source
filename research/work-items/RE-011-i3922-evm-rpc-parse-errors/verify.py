"""RE-011 #3922. Static comparison of the jsonrpsee positional reader and two parse diagnostics."""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ARGS, OBJECT, NEXT = 0x2F1DFE0, 0x2F1E1E0, 0x173F540
TARGETS = (
    (NEXT, 0x173F9A7, "jsonrpsee_types", "ParamsSequence4next17h", "ParamsSequence::next::<alloy_primitives::Bytes>"),
    (ARGS, 0x2F1E1D2, "jsonrpsee_core", "14log_fail_parse17h", "proc_macros_support::log_fail_parse"),
    (OBJECT, 0x2F1E33F, "jsonrpsee_core", "24log_fail_parse_as_object17h", "proc_macros_support::log_fail_parse_as_object"),
)
# Anchors for symbols whose bodies are external to the three comparisons.
EXTERNAL = {
    0x16FD060: "StreamDeserializer", 0x16806C0: "slice_error_fail", 0x16C7620: "Debug",
    0x141E3A0: "format_inner", 0x141E264: "handle_error", 0x635DE30: "_rjem_sdallocx",
    0x6355830: "_rjem_malloc", 0x173F9B0: "invalid_params", 0x16E0940: "trim_start_matches",
    0x17024E0: "ErrorObject5owned", 0x1680CAB: "panic_in_cleanup", 0x64FEE60: "MAX_LEVEL",
    0x5CFFDC0: "__is_enabled", 0x5D004C0: "get_default", 0x5D000D0: "DefaultCallsite8register",
    0x1680BD0: "expect_failed", 0x2F1DD80: "Display", 0x2F1E340: "Display",
}
METHODS = {0x5D002E0: "set_interest", 0x2F1E360: "metadata", 0x2F1DFD0: "private_type_id", 0x5D00090: "6record"}
# Prior independent Rust caller packets. Only the rows selected here enter the xref count.
CALLERS = {
    "i3922-jsonrpsee-server-glue": (0, 1, 3, 4, 6, 13),
    "i3922-paired-request-polls": (0, 1, 2, 3),
    "i3922-call-request-poll": (0,),
    "node115-evm-rpc-identity-batch-7": (0, 1, 2, 3, 4, 5),
    "node115-evm-rpc-identity-batch-10": (0,),
    "node115-evm-rpc-identity-batch-11": (0,),
}
SHARD = ROOT / "research/byte-windows/evm-rpc-parse-errors.json"


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def i32(data, off):
    return struct.unpack_from("<i", data, off)[0]


class Image:
    def __init__(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        check(digest(self.data) == SHA, "target digest")
        sec = [s for s in sections(self.data) if s["address"]]
        self.sections = {s["name"]: s for s in sec}
        self.fdes = {f["start"]: f for f in eh_frame_records(self.data, sec)[1]}
        self.dyn = {}
        for section in (".rela.dyn", ".rela.plt"):
            for off, info, add in struct.iter_unpack("<QQq", self.contents(section)):
                self.dyn[off] = (info & 0xFFFFFFFF, add, info >> 32)
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

    def contents(self, name):
        s = self.sections[name]
        return self.data[s["offset"]:s["offset"] + s["size"]]

    def section(self, va):
        return next(s for s in self.sections.values() if s["address"] <= va < s["address"] + s["size"])

    def raw(self, va, size):
        s = self.section(va)
        check(0 < size <= s["address"] + s["size"] - va, "section extent")
        at = s["offset"] + va - s["address"]
        return self.data[at:at + size]

    def relative(self, slot):
        reloc = self.dyn.get(slot)
        check(reloc and reloc[0] == 8 and reloc[2] == 0, "expected R_X86_64_RELATIVE")
        return reloc[1]

    def resolve(self, addr, kind):
        section = self.section(addr)["name"]
        if section == ".plt":
            check(kind == 4 and self.raw(addr, 2) == b"\xff\x25", "PLT jump")
            addr += 6 + i32(self.raw(addr, 6), 2)
            check(self.section(addr)["name"] == ".got.plt", "PLT slot")
        elif kind == 9:
            check(section == ".got", "expected GOT")
            if self.dyn[addr][0] == 8:
                return self.relative(addr)
        else:
            check(section not in (".got", ".got.plt"), "unexpected GOT")
            return addr
        typ, add, n = self.dyn[addr]
        check(typ in (6, 7) and add == 0 and n, "dynamic import")
        name = struct.unpack_from("<I", self.contents(".dynsym"), 24 * n)[0]
        return self.contents(".dynstr")[name:].split(b"\0")[0].decode()

    def operands(self, start, size):
        insns = list(self.md.disasm(self.raw(start, size), start))
        check(insns and insns[-1].address + insns[-1].size == start + size, "incomplete decode")
        starts = {i.address for i in insns}
        fields = {}
        for i in insns:
            pos = i.address - start
            if i.group(capstone.CS_GRP_JUMP):
                check(i.operands[0].type == capstone.CS_OP_IMM and i.operands[0].imm in starts,
                      "jump outside instruction starts")
            if i.disp_size == 4 and "rip" in i.op_str:
                check(i.disp_offset + 4 == i.size, "unexpected RIP operand")
                fields[pos + i.disp_offset] = (9 if i.mnemonic == "call" else 2, i.address + i.size + i.disp)
            if i.mnemonic == "call" and i.imm_size == 4:
                fields[pos + i.imm_offset] = (4, i.operands[0].imm)
        return fields


def check_unwind(image, fde, obj):
    source = bytes.fromhex(obj["fde_hex"])
    raw = image.raw(fde["fde"], 4)
    target = image.raw(fde["fde"], 4 + i32(raw, 0))
    skip = 21 if fde["lsda"] else 17
    # The CIE back-reference, linked start and optional LSDA address are layout-dependent.
    check(source[:4] == target[:4] and source[12:17] == target[12:17] and source[skip:] == target[skip:],
          "FDE instructions")
    table = bytes.fromhex(obj["lsda_hex"])
    check(bool(fde["lsda"]) == bool(table), "LSDA presence")
    if table:
        check(image.raw(fde["lsda"], len(table)) == table, "LSDA contents")


def follow(image, objects, bound, label, address):
    """Check static bytes and every absolute edge, including both directions of a callsite cycle."""
    if label in bound:
        check(bound[label] == address, "inconsistent static binding")
        return
    bound[label] = address
    source = objects[label]
    value = bytes.fromhex(source["hex"])
    check(image.raw(address, len(value)) == value, "different static payload")
    actual = {i for i in range(len(value)) if address + i in image.dyn}
    check(actual == {edge["offset"] for edge in source["edges"]}, "static pointer coverage")
    for edge in source["edges"]:
        dst = image.relative(address + edge["offset"])
        child, add = edge["symbol"], edge["addend"]
        if child in objects:
            follow(image, objects, bound, child, dst - add)
        else:
            check(not add and dst in image.fdes and dst in METHODS and METHODS[dst] in child,
                  "vtable method")


def test_body(image, obj, target, objects, bound, symbols):
    start, end, crate, name, label = target
    fde = image.fdes[start]
    code = bytes.fromhex(obj["code"])
    check(end == fde["end"] and len(code) == end - start, "FDE extent")
    check(crate in obj["symbol"] and name in obj["symbol"], "root identity")
    body = image.raw(start, len(code))
    fields = obj["relocations"]
    stats = compare(code, body, fields)
    check(stats["relocation_qualified"] and not stats["non_relocation_difference_offsets"], "code mismatch")
    check_unwind(image, fde, obj)
    ops = image.operands(start, len(code))
    check([r["offset"] for r in fields] == sorted(ops), "executable field coverage")
    refs = []
    for field in fields:
        off, addend, kind = field["offset"], field["addend"], field["type"]
        name = field["symbol"]
        op, effective = ops[off]
        # MAX_LEVEL is loaded via GOT rather than called.
        if "MAX_LEVEL" in name:
            check(op == 2, "level load")
            op = 9
        check(op == kind and code[off:off + 4] == bytes(4), "unexpected relocation operand")
        base = start + off + i32(body, off) - addend
        check(effective == base + 4 + addend and addend in (-4, 12), "relocation equation")
        dst = image.resolve(base, kind)
        if name in objects:
            check(kind == 2 and (addend == -4 or "__CALLSITE" in name), "static field addend")
            follow(image, objects, bound, name, dst)
        else:
            check(addend == -4, "callee addend")
            if isinstance(dst, str):
                check(name == dst and dst in ("memcpy", "_Unwind_Resume"), "import identity")
            else:
                check(dst in EXTERNAL and EXTERNAL[dst] in name, "callee identity")
                if dst == 0x64FEE60:
                    check(image.raw(dst, 8) == struct.pack("<Q", 5), "tracing level")
                else:
                    check(dst in image.fdes, "external FDE")
            check(symbols.setdefault(name, dst) == dst, "inconsistent code binding")
        refs.append(dict(offset=off, address=base, destination=dst))
    return dict(start=start, end=end, label=crate + "::" + label, fde=fde,
                target_body_sha256=digest(body), source_body_sha256=digest(code),
                raw_equal_bytes=stats["raw_equal_bytes"], raw_difference_offsets=stats["raw_difference_offsets"],
                references=refs)


def callers(image):
    rows = []
    for packet, indices in CALLERS.items():
        path = HERE.parent / ("RE-011-" + packet) / "records.json"
        prior = json.loads(path.read_text())["records"]
        for idx in indices:
            rec = prior[idx]
            start, end = rec["start"], rec["end"]
            body = image.raw(start, end - start)
            check(image.fdes[start]["end"] == end and digest(body) == rec["target_body_sha256"], "caller FDE")
            instructions = list(image.md.disasm(body, start))
            check(instructions[-1].address + instructions[-1].size == end, "caller decode")
            sites = {}
            for ins in instructions:
                if ins.mnemonic != "call":
                    continue
                if ins.disp_size == 4 and "rip" in ins.op_str:
                    at = ins.address + ins.size + ins.disp
                    if at in (0x64E21A8, 0x64E21B0):
                        sites[ins.address - start + ins.disp_offset] = at
                if ins.imm_size == 4 and ins.operands[0].imm == NEXT:
                    sites[ins.address - start + ins.imm_offset] = NEXT
            seen = []
            for r in rec["relocations"]:
                off, kind = r["offset"], r.get("type", r.get("kind"))
                addr = start + off + 4 + i32(body, off)
                if addr not in (0x64E21A8, 0x64E21B0, NEXT):
                    continue
                check(r["addend"] == -4 and sites.pop(off, None) == addr, "caller field")
                if addr == NEXT:
                    check(kind == 4 and body[off-1] == 0xE8 and start == 0x16B3DD0, "positional call")
                    dst = addr
                else:
                    check(kind == 9 and body[off-2:off] == b"\xff\x15", "diagnostic call")
                    dst = image.relative(addr)
                    check(dst == (ARGS if addr == 0x64E21B0 else OBJECT), "diagnostic GOT")
                seen.append([off, dst])
            check(seen and not sites, "missing caller")
            rows.append(dict(packet=packet, index=idx, start=start, fields=seen))
    counts = Counter(dst for row in rows for _, dst in row["fields"])
    check(counts == {NEXT: 1, ARGS: 33, OBJECT: 19} and len({r["start"] for r in rows}) == 19, "xref totals")
    return sorted(rows, key=lambda r: r["start"])


def measure(image, src):
    data = src["data"]
    bound = {crate: {} for crate in data}
    symbols, rows, blob = {}, [], b""
    for target, obj in zip(TARGETS, src["records"], strict=True):
        crate = target[2]
        row = test_body(image, obj, target, data[crate], bound[crate], symbols)
        row.update({key: obj[key] for key in ("symbol", "relocations", "fde_hex", "lsda_hex")})
        row["source_offset"] = len(blob)
        rows.append(row)
        blob += bytes.fromhex(obj["code"])
    check(all(set(bound[k]) == set(v) for k, v in data.items()), "unreached data")
    # Both debug events have identical severity and one field. Reject swapped sites.
    core = bound["jsonrpsee_core"]
    for role, address in (("14log_fail_parse", 0x6461A50), ("24log_fail_parse_as_object", 0x6461B00)):
        check([a for s, a in core.items() if role + "10__CALLSITE4META" in s] == [address],
              "event identity")
    check(len(set(symbols.values())) == len(symbols), "aliased external symbols")
    check(set(EXTERNAL) | {"memcpy", "_Unwind_Resume"} == set(symbols.values()), "external coverage")
    report = dict(packet=HERE.name, target="node115", target_sha256=SHA, bodies_sha256=digest(blob),
                  component="evm-rpc", dependency="vendored-crates", records=rows, data=data,
                  bindings=bound, xrefs=callers(image))
    return report, blob


def read_sources(doc, blob):
    objs = []
    for row in doc["records"]:
        offset, n = row["source_offset"], row["end"] - row["start"]
        obj = {key: row[key] for key in ("symbol", "relocations", "fde_hex", "lsda_hex")}
        obj["code"] = blob[offset:offset + n].hex()
        objs.append(obj)
    return {"records": objs, "data": doc["data"]}


def shard(report):
    base = f"research/work-items/{HERE.name}"
    evidence = base + "/records.json"
    out = []
    for i, rec in enumerate(report["records"]):
        start, end = rec["start"], rec["end"]
        source = dict(path=base + "/bodies.bin", encoding="binary", offset=rec["source_offset"],
                      length=end - start, body_sha256=rec["source_body_sha256"])
        out.append(dict(id=f"node115-i3922-parse-errors-{start:x}", target="node115",
                        label=f'{rec["label"]} (jsonrpsee 0.26.1, {start:#x})',
                        component="evm-rpc", dependency="vendored-crates",
                        dependency_identity="vendored-crates:" + TARGETS[i][2],
                        start=start, end=end, source=source, source_kind="published-crate rebuild",
                        target_body_sha256=rec["target_body_sha256"], evidence=evidence,
                        boundary_basis="Complete #115 .text FDE, independent STT_FUNC, decoded calls and static data.",
                        relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(schema_version=1, windows=out)


def controls(image, src):
    """Challenge the comparison before any manifest, digest or saved-result check."""
    rejected = []

    def attempt(obj, index, msg, data=None):
        crate = TARGETS[index][2]
        try:
            test_body(image, obj, TARGETS[index], data or src["data"][crate], {}, {})
        except ValueError as error:
            check(str(error) == msg, f"wrong rejection for {msg}: {error}")
            rejected.append(msg)
            return
        raise ValueError("accepted mutation " + msg)

    for index, row in enumerate(src["records"]):
        attempt(dict(row, code=row["code"][2:]), index, "FDE extent")
        attempt(dict(row, code="90" + row["code"][2:]), index, "code mismatch")
        attempt(dict(row, relocations=row["relocations"][1:]), index, "code mismatch")
        field = deepcopy(row)
        field["relocations"][0]["type"] = 9 if row["relocations"][0]["type"] != 9 else 2
        attempt(field, index, "unexpected relocation operand")
        u = bytearray.fromhex(row["fde_hex"])
        u[21] ^= 1
        attempt(dict(row, fde_hex=u.hex()), index, "FDE instructions")
    parser, diag, other = src["records"]
    attempt(dict(parser, lsda_hex=parser["lsda_hex"][:-2] + "ff"), 0, "LSDA contents")
    redirect = deepcopy(parser)
    redirect["relocations"][0]["symbol"] = parser["relocations"][10]["symbol"]
    attempt(redirect, 0, "callee identity")
    # Change the compiler addend of a +16 interest load to reach the metadata pointer instead.
    stale = deepcopy(diag)
    next(r for r in stale["relocations"] if r["addend"] == 12)["addend"] = -4
    attempt(stale, 1, "different static payload")
    graph = src["data"]["jsonrpsee_core"]
    key = next(k for k in graph if "14log_fail_parse10__CALLSITE4META" in k)
    bad = deepcopy(graph)
    bad[key]["edges"].pop()
    attempt(diag, 1, "static pointer coverage", bad)
    cycle = deepcopy(graph)
    edge = next(e for e in cycle[key]["edges"] if e["offset"] == 64)
    edge["addend"] = 24
    attempt(diag, 1, "inconsistent static binding", cycle)
    bad = deepcopy(graph)
    table = next(d for d in bad.values() if len(d["hex"]) == 64)
    table["edges"][0]["symbol"] = "unknown_method"
    attempt(other, 2, "vtable method", bad)
    for index, crate, line in ((0, "jsonrpsee_types", 194), (1, "jsonrpsee_core", 9), (2, "jsonrpsee_core", 14)):
        bad = deepcopy(src["data"][crate])
        loc = next(d for d in bad.values() if len(d["hex"]) == 48 and i32(bytes.fromhex(d["hex"]), 16) == line)
        raw = bytearray.fromhex(loc["hex"])
        raw[16] ^= 1
        loc["hex"] = raw.hex()
        attempt(src["records"][index], index, "different static payload", bad)
    return len(rejected)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path, help="compare a fresh objects.py output")
    parser.add_argument("--write", action="store_true", help="emit the packet and shard from --objects")
    args = parser.parse_args()
    image = Image()
    path, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.write:
        check(args.objects, "--write requires --objects")
        doc, blob = measure(image, json.loads(args.objects.read_text()))
        path.write_text(json.dumps(doc, sort_keys=True, indent=1) + "\n")
        bodies.write_bytes(blob)
        SHARD.write_text(json.dumps(shard(doc), indent=2, sort_keys=True) + "\n")
    saved, blob = json.loads(path.read_text()), bodies.read_bytes()
    source = read_sources(saved, blob)
    if args.objects:
        check(source == json.loads(args.objects.read_text()), "fresh object records differ")
    report, raw = measure(image, source)
    check(saved == report and raw == blob, "committed records differ")
    exp_shard, live_shard = shard(report), json.loads(SHARD.read_text())
    check(live_shard.get("schema_version") == exp_shard["schema_version"], "shard schema")
    check(len(live_shard["windows"]) == len(exp_shard["windows"]), "shard count")
    for live_w, exp_w in zip(live_shard["windows"], exp_shard["windows"], strict=True):
        cur = live_w
        while cur != exp_w and "prior_candidate" in cur:
            cur = cur["prior_candidate"]
        check(cur == exp_w, "shard does not match")
        check((live_w["start"], live_w["end"], live_w["target_body_sha256"]) ==
              (exp_w["start"], exp_w["end"], exp_w["target_body_sha256"]), "shard extent drift")
    print("node115", SHA)
    for row in report["records"]:
        print(f'{row["start"]:#x}..{row["end"]:#x} {row["label"]} raw={row["raw_equal_bytes"]}/'
              f'{row["end"] - row["start"]} fields={len(row["relocations"])} '
              f'LSDA={len(row["lsda_hex"]) // 2} B FDE instructions agree')
    print(f'PASS 3 FDEs {len(blob)} B, {sum(r["raw_equal_bytes"] for r in report["records"])} B raw equal, '
          f'{sum(len(r["relocations"]) for r in report["records"])} fields, 0 differences outside fields')
    statics = [v for group in source["data"].values() for v in group.values()]
    print(f'PASS {len(statics)} static objects, {sum(len(d["hex"]) // 2 for d in statics)} B, '
          f'{sum(len(d["edges"]) for d in statics)} absolute edges, no data registration')
    for row in report["xrefs"]:
        print(f'caller {row["start"]:#x}', *(f'+{o}->{dst:#x}' for o, dst in row["fields"]))
    print("PASS 19 caller FDEs, 53 calls including 1 positional, 33 argument, 19 object")
    print(f"PASS {controls(image, source)} corruption controls")


if __name__ == "__main__":
    main()
