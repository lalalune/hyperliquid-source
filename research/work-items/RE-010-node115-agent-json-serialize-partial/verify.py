"""RE-010 #3914: rebuild the node #115 MainAgent / ExtraAgent pretty-JSON serializers twice and compare (PARTIAL).

Never runs either ELF. Both rebuilt functions have the target sizes (709 B and 773 B) and the same calls, but a
few instructions differ: the rebuild keeps the Option tag (MainAgent) or one of the two skip-check values
(ExtraAgent) in a callee-saved register across the opening-brace write, where the target reloads it from self.
The script pins those counts, so any improvement or regression changes its output.
"""
import difflib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]
BIN = "hl_l1s_maser_bin"
TARGETS = [("MainAgent", 0x3be9170, 0x3be9435, "agent_tracker..MainAgent$GT$9serialize"),
           ("ExtraAgent", 0x3be99b0, 0x3be9cb5, "agent_tracker..ExtraAgent$GT$9serialize")]
CALLEES = dict([
    (0x3ee7590, "serialize_raw"),
    (0x43bd910, "do_reserve_and_handle"),
    (0x4713ba0, "serialize_key"),
    (0x46576f0, "serialize_entry17he2090545e43c537f"),
    (0x4663600, "serialize_entry17h0e587635f8b1319c"),
])
GOT = dict([(0x64e0b08, "Error6syntax"), (0x64df730, "panicking5panic"), (0x64df520, "panic_const_add_overflow"),
            (0x64df848, "panic_const_sub_overflow")])
EXPECTED = dict(
    MainAgent=dict(target_bytes=709, rebuild_bytes=709, target_insns=173, rebuild_insns=174, diff_lines=57,
                   diff_lines_branch_labels_masked=11),
    ExtraAgent=dict(target_bytes=773, rebuild_bytes=773, target_insns=192, rebuild_insns=192, diff_lines=20,
                    diff_lines_branch_labels_masked=16))


def read(data, secs, va, n):
    hit = [s for s in secs if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
           and s["type"] != 8]
    require(len(hit) >= 1, "unmapped 0x%x" % va)
    s = hit[0]
    return data[va - s["address"] + s["offset"]:va - s["address"] + s["offset"] + n]


def table(data, secs, name):
    s, = [s for s in secs if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def relative(data, secs):
    out = dict()
    for va, info, add in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")):
        if info & 0xffffffff == 8:
            out[va] = add
    return out


def globdat(data, secs):
    """GOT slots filled by R_X86_64_GLOB_DAT, named by their .dynsym entry."""
    names = table(data, secs, ".dynstr")
    dyn = list(struct.iter_unpack("<IBBHQQ", table(data, secs, ".dynsym")))
    out = dict()
    for va, info, add in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")):
        if info % 4294967296 == 6:
            n = dyn[info // 4294967296][0]
            out[va] = names[n:names.index(0, n)].decode()
    return out


def symbols(data, secs):
    names = table(data, secs, ".strtab")
    out = dict()
    for name, info, other, shndx, value, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab")):
        if info & 0xf == 2 and size:
            out[value] = (names[name:names.index(0, name)].decode(), size)
    return out


def plt_ranges(secs):
    return [(s["address"], s["address"] + s["size"]) for s in secs if s["name"] in (".plt", ".plt.sec")]


def unique(name, values):
    hit = [v for v in values if v in name]
    require(len(hit) == 1, "unmapped probe reference %s" % name)
    return hit[0]


# Entry labels in records.json belong to the original probe. Resolve each
# current monomorph from the caller, the complete FDE and its references.
VALUE = 0x46576f0
NAME = 0x4663600
MESSAGE = b"internal error: entered unreachable code"
# Each offset points to a signed disp32, first in the target and then in the probe.
LITERALS = {
    "MainAgent": [(92, 94, b"v"), (134, 136, b"a"), (556, 556, MESSAGE)],
    "ExtraAgent": [(96, 100, b"n"), (162, 160, b"v"), (203, 201, b"a"), (620, 620, MESSAGE)],
}
CALLS = {"MainAgent": [(108, 110, VALUE)], "ExtraAgent": [(112, 116, NAME), (175, 173, VALUE)]}
# The callee fields are the same in both images. They reference serialize_key,
# the value writer, the error and its location, panic and RawVec reserve calls.
ENTRIES = {
    VALUE: (0x46577ee, (16, 101, 169, 176, 187, 211, 244), 0x4592eb0, "11collect_str"),
    NAME: (0x4663742, (15, 117, 171, 178, 189, 222, 270, 309), 0x46708b0, "27format_escaped_str_contents"),
}


def destination(body, start, field, opcode):
    require(body[field - len(opcode):field] == opcode, "wrong reference opcode")
    return start + field + 4 + struct.unpack_from("<i", body, field)[0]


# The caller loads memcpy and calls four internal helpers through the GOT.
# The first displacement moves with the differing register allocation.
GOT_FIELDS = {
    "MainAgent": ((353, 355), 505, 574, 692, 705),
    "ExtraAgent": ((422, 424), 523, 638, 756, 769),
}
GOT_TARGETS = (
    (0x64df508, None, None, "memcpy"),
    (0x64e0b08, 0x5c54800, 121, r"_ZN10serde_json5error5Error6syntax17h[0-9a-f]{16}E"),
    (0x64df730, 0x1680e60, 18, r"_RNvNtCs\w+_4core9panicking5panic"),
    (0x64df520, 0x1681da0, 25, r"_RNvNtNtCs\w+_4core9panicking11panic_const24panic_const_add_overflow"),
    (0x64df848, 0x1681e40, 25, r"_RNvNtNtCs\w+_4core9panicking11panic_const24panic_const_sub_overflow"),
)
LOCATION_FIELDS = {"MainAgent": (563, 686, 699), "ExtraAgent": (627, 750, 763)}
LOCATIONS = ((0x6493ad0, 664, 42), (0x64787e0, 2022, 9), (0x64787c8, 2032, 9))


def got_fields(name, probe):
    memcpy, *calls = GOT_FIELDS[name]
    return (memcpy[int(probe)], *calls)


def check_link_fields(data, secs, fdes, bodies, callers, syms=None):
    probe = syms is not None
    shared = {}

    def bind(key, addr, section, size):
        section, = [s for s in secs if s["name"] == section]
        require(section["address"] <= addr and addr + size <= section["address"] + section["size"],
                "wrong reference section")
        require(addr == shared.setdefault(key, addr) and (probe or addr == key), "wrong shared destination")

    for name, body in bodies.items():
        for off, (slot, target, _, _) in zip(got_fields(name, probe), GOT_TARGETS, strict=True):
            op = b"\x48\x8b\x2d" if target is None else b"\xff\x15"
            bind(slot, destination(body, callers[name], off, op), ".got", 8)
        for off, (location, line, _) in zip(LOCATION_FIELDS[name], LOCATIONS, strict=True):
            op = b"\x48\x8d\x15" if line == 664 else b"\x48\x8d\x3d"
            bind(location, destination(body, callers[name], off, op), ".data.rel.ro", 24)

    rows = {addr: [] for addr in shared.values()}
    for slot, info, add in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")):
        if slot in rows:
            rows[slot].append((info, add))
    require(len(rows) == 8 and all(len(group) == 1 for group in rows.values()), "missing or ambiguous relocation")
    for slot, target, size, pattern in GOT_TARGETS:
        (info, dest), = rows[shared[slot]]
        if target is None:
            require(info & 0xffffffff == 6 and dest == 0 and globdat(data, secs)[shared[slot]] == pattern,
                    "wrong memcpy import")
            continue
        require(info == 8 and (probe or dest == target), "wrong GOT relocation")
        if probe:
            symbol, length = syms.get(dest, ("", 0))
            require(re.fullmatch(pattern, symbol) and length == size, "wrong GOT symbol or size")
        text, = [s for s in secs if s["name"] == ".text"]
        require(text["address"] <= dest and dest + size <= text["address"] + text["size"], "helper outside .text")
        helper, = [f for f in fdes if f["start"] == dest]
        require(helper["end"] == dest + size and (helper["lsda"] is not None) == (target == 0x5c54800),
                "wrong GOT helper extent or LSDA")
    for location, line, col in LOCATIONS:
        addr = shared[location]
        (info, path), = rows[addr]
        require(info == 8, "wrong Location relocation")
        bind(0x449ad3, path, ".rodata", 1)
        length, row, column = struct.unpack("<QII", read(data, secs, addr + 8, 16))
        suffix = (b"/src/node-runtime/vendor/serde_json-1.0.154/src/ser.rs" if probe else
                  b"/code_Mainnet/z_vendor/serde_json/src/ser.rs")
        require((row, column) == (line, col) and read(data, secs, path, length).endswith(suffix),
                "wrong caller panic location")


def check_image(data, secs, fdes, callers, syms=None):
    probe = syms is not None
    rel = relative(data, secs)
    text, = [s for s in secs if s["name"] == ".text"]
    starts, endpoints, caller_bodies = {}, {}, {}

    def function(address, size):
        fde, = [r for r in fdes if r["start"] == address]
        require(text["address"] <= address and address + size <= text["address"]+text["size"], "outside .text")
        require(fde["end"] == address + size and fde["lsda"] is None, "wrong FDE extent")
        return read(data, secs, address, size)

    for name, start, end, _ in TARGETS:
        va = callers[name]
        body = caller_bodies[name] = function(va, end - start)
        for a, b, literal in LITERALS[name]:
            opcode = b"\x48\x8d\x3d" if literal == MESSAGE else b"\x48\x8d\x35"
            ref = destination(body, va, b if probe else a, opcode)
            require(read(data, secs, ref, len(literal)) == literal, "wrong caller literal")
        for a, b, role in CALLS[name]:
            dest = destination(body, va, b if probe else a, b"\xe8")
            require(dest == starts.setdefault(role, dest) and (probe or dest == role), "wrong entry destination")

    check_link_fields(data, secs, fdes, caller_bodies, callers, syms)
    bodies = {}
    for role, (end, offsets, writer, writer_name) in ENTRIES.items():
        va, size = starts[role], end-role
        if probe:
            symbol, length = syms[va]
            require(symbol.startswith("_ZN10serde_core3ser12SerializeMap15serialize_entry17h") and
                    length == size, "wrong SerializeMap entry symbol or length")
        body = function(va, size)
        key, value, message, location, panic, *reserve = offsets
        for off, target, tag in [(key, 0x4713ba0, "13serialize_key"), (value, writer, writer_name),
                                 (panic, 0x1680e60, "panicking5panic"),
                                 *((o, 0x43bd910, "21do_reserve_and_handle") for o in reserve)]:
            if off == panic:
                slot = destination(body, va, off, b"\xff\x15")
                require(probe or slot == 0x64df730, "wrong panic slot")
                dest = rel[slot]
            else:
                dest = destination(body, va, off, b"\xe8")
            require(dest == endpoints.setdefault(target, dest), "inconsistent helper destination")
            require(tag in syms[dest][0] if probe else dest == target, "wrong helper destination")
        msg = destination(body, va, message, b"\x48\x8d\x3d")
        require(read(data, secs, msg, len(MESSAGE)) == MESSAGE, "wrong entry panic message")
        loc = destination(body, va, location, b"\x48\x8d\x15")
        n, line, col = struct.unpack("<QII", read(data, secs, loc + 8, 16))
        path = read(data, secs, rel[loc], n)
        require(b"serde_json" in path and path.endswith(b"/src/ser.rs") and (line, col) == (664, 42),
                "wrong entry panic location")
        bodies[role] = body
    return {va: CALLEES[role] for role, va in starts.items()}, bodies


def check_fields(old, new, offsets):
    require(len(old) == len(new), "size drift")
    changed = [i for i, (a, b) in enumerate(zip(old, new)) if a != b]
    require(set(changed) <= {i for off in offsets for i in range(off, off + 4)}, "non-operand drift")
    return changed


def compare_snapshot(saved, rebuilt):
    # Preserve the old raw result, even when the current compiler orders the
    # two entries differently or shifts the literal block relative to .text.
    require(digest(saved) == "0b732ebe943541606fa3d7c183aa1aa9f97b3cc3c87af2aef63d2a935548e86d",
            "original body.bin drift")
    shifts = {"literal": set(), "got": set(), "location": set()}
    pos = 0
    for name, start, end, _ in TARGETS:
        old = saved[pos:pos + end - start]
        new = rebuilt[pos:pos + end - start]
        groups = {"literal": [b for _, b, _ in LITERALS[name]],
                  "got": got_fields(name, True), "location": LOCATION_FIELDS[name]}
        offsets = [b for _, b, _ in CALLS[name]] + [off for fields in groups.values() for off in fields]
        changed = check_fields(old, new, offsets)
        for group, fields in groups.items():
            for off in fields:
                shifts[group].add(struct.unpack_from("<i", new, off)[0] - struct.unpack_from("<i", old, off)[0])
        print(name, "rebuilt", digest(new), "raw differences from body.bin", changed, file=sys.stderr)
        pos += end - start
    require(pos == len(saved) == len(rebuilt), "inconsistent size")
    for group, deltas in shifts.items():
        require(len(deltas) == 1, "inconsistent %s layout" % group)
        print(group, "displacement change", next(iter(deltas)), file=sys.stderr)


def stream(body, start, data, secs, syms=None, entries=None):
    """Instructions with in-body branches as instruction indexes and outside references as callee names."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(md.disasm(body, start))
    require(sum(i.size for i in insns) == len(body), "disassembly gap")
    index = dict((i.address, n) for n, i in enumerate(insns))
    rel = relative(data, secs)
    plts = plt_ranges(secs)
    out, pads = [], 0
    for i in insns:
        if i.mnemonic in ("nop", "int3"):
            pads += 1
            continue
        ops = i.op_str
        m = re.fullmatch(r"0x([0-9a-f]+)", ops)
        if m and (i.mnemonic == "call" or i.mnemonic.startswith("j")):
            d = int(m.group(1), 16)
            if d in index:
                ops = "L%d" % index[d]
            elif syms is None:
                require(d in CALLEES, "unmapped target callee 0x%x" % d)
                ops = CALLEES[d]
            elif any(a <= d < b for a, b in plts):
                ops = "@plt"
            elif d in entries:
                ops = entries[d]
            else:
                ops = unique(syms[d][0], [v for k, v in CALLEES.items() if k not in ENTRIES])
        m = re.search(r"\[rip ([+-]) 0x([0-9a-f]+)\]", ops)
        if m:
            disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            d = i.address + i.size + disp
            if not any(x["name"] == ".got" and x["address"] <= d < x["address"] + x["size"] for x in secs):
                ops = ops[:m.start()] + "[DATA]" + ops[m.end():]
                out.append((i.mnemonic, ops))
                continue
            glob = globdat(data, secs)
            if d in glob:
                ops = ops[:m.start()] + "[GOT:" + glob[d] + "]" + ops[m.end():]
                out.append((i.mnemonic, ops))
                continue
            require(d in rel, "GOT slot 0x%x has no RELATIVE relocation (%s %s at 0x%x)" % (d, i.mnemonic, i.op_str, i.address))
            if syms is None:
                require(d in GOT, "unmapped target GOT 0x%x" % d)
                name = GOT[d]
            else:
                name = unique(syms[rel[d]][0], GOT.values())
            ops = ops[:m.start()] + "[GOT:" + name + "]" + ops[m.end():]
        out.append((i.mnemonic, ops))
    return out, pads


def target(data, secs, fdes, start, end):
    fde, = [r for r in fdes if r["start"] == start]
    require(fde["end"] == end, "FDE changed")
    body = read(data, secs, start, end - start)
    return body, fde, stream(body, start, data, secs)


def build(path, expected_entries):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "harness/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release" / BIN).read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    callers = {}
    for name, start, end, sym in TARGETS:
        (va, (_, size)), = [(v, x) for v, x in syms.items() if sym in x[0]]
        require(size == end - start, "wrong caller symbol size")
        callers[name] = va
    entries, bodies = check_image(data, secs, eh_frame_records(data, secs)[1], callers, syms)
    for role, body in bodies.items():
        check_fields(expected_entries[role], body, ENTRIES[role][1])
    out = {}
    for name, va in callers.items():
        body = read(data, secs, va, syms[va][1])
        out[name] = (body, stream(body, va, data, secs, syms, entries))
    return out, entries, bodies


def main():
    write = "--write" in sys.argv
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fdes = eh_frame_records(data, secs)[1]
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        callers = {name: start for name, start, _, _ in TARGETS}
        _, target_entries = check_image(data, secs, fdes, callers)
        built = build(Path(tmp) / "first", target_entries)
        require(built == build(Path(tmp) / "second", target_entries), "build drift")
    first = built[0]
    saved = (HERE / "body.bin").read_bytes()
    rebuilt = b"".join(first[name][0] for name, *_ in TARGETS)
    compare_snapshot(saved, rebuilt)
    result, detail, pos = {}, {}, 0
    for name, start, end, sym in TARGETS:
        captured, fde, (tins, tpads) = target(data, secs, fdes, start, end)
        body, (pins, ppads) = first[name]
        # records.json describes the original linked body. Check its hash
        # separately from the current linker's raw result printed above.
        original = saved[pos:pos + len(body)]
        pos += len(body)
        lines = list(difflib.unified_diff([" ".join(t) for t in tins], [" ".join(p) for p in pins],
                                          "target", "rebuild", n=0, lineterm=""))
        changed = [x for x in lines if x[:1] in "+-" and x[:3] not in ("+++", "---")]
        masked = list(difflib.unified_diff([re.sub(r"\bL[0-9]+\b", "L", " ".join(t)) for t in tins],
                                           [re.sub(r"\bL[0-9]+\b", "L", " ".join(p)) for p in pins],
                                           "target", "rebuild", n=0, lineterm=""))
        masked_changed = [x for x in masked if x[:1] in "+-" and x[:3] not in ("+++", "---")]
        result[name] = dict(target_bytes=len(captured), rebuild_bytes=len(body), target_insns=len(tins),
                            rebuild_insns=len(pins), diff_lines=len(changed),
                            diff_lines_branch_labels_masked=len(masked_changed))
        detail[name] = dict(fde=fde, target_body_sha256=digest(captured), source_body_sha256=digest(original),
                            target_padding_insns=tpads, rebuild_padding_insns=ppads, diff=lines,
                            diff_branch_labels_masked=masked)
    require(result == EXPECTED, "result changed %r" % result)
    toml = (HERE / "harness/Cargo.toml").read_text()
    report = dict(target_sha256=SHA, cargo=CARGO, status="partial", builds=2,
                  profile=toml[toml.index("[profile.release]"):toml.index("[patch")].strip(),
                  l1_profile=toml[toml.index("[profile.release.package"):].strip(),
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  callees=dict((hex(k), v) for k, v in sorted(CALLEES.items())),
                  got=dict((hex(k), v) for k, v in sorted(GOT.items())),
                  functions=detail, comparison=result)
    path = HERE / "records.json"
    value = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    if write:
        require(saved == rebuilt, "cannot replace the original linked layout")
        path.write_bytes(value)
    require(path.read_bytes() == value, "drift in records.json")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
