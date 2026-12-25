"""RE-009 #3923. Compare complete rustc functions, their calls, data and unwind.

Read the pinned binary as data only. No captured code is loaded or run.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uw
from byte_progress import compare, require, digest as sha

peer = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-checkpoint-execution/verify.py"))
Target, operands = peer["Target"], peer["operands"]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OWNER, ARGS = 0x38C40F0, 0x3D71A60
SHA_BODY = {
    OWNER: "576fe3e661eb301a38ef9ecc9bf360e9a305b6ceaa27f6bcf33a7205b1c403d5",
    ARGS: "393fb6eb0ef67497e172df8fce9f957b43ffb813dd67d5bc839398515e50c15f",
}
METRICS = {OWNER: (4350, 3867, 3842, 34, 1), ARGS: (920, 873, 872, 3, 37)}
# Resolved .got sites, with a name fragment checked on the corresponding
# compiler relocation. These are operand bindings, not transitive matches.
GOT = {
    0x64E0918: (0x64F06C0, "STATIC_CONFIG"),
    0x64DF6E8: (0x141E3A0, "format_inner"),
    0x64E0B68: (0x150CE90, "liner_date..Day"),
    0x64DF4A0: (0x635DE30, "_rjem_sdallocx"),
    0x64E0928: (0x1500A60, "is_dir"),
    0x64E09D0: (0x15021D0, "list"),
    0x64E11D8: (0x1564620, "suffix"),
    0x64E0A98: (0x1689420, "Display3fmt"),
    0x64E0950: (0x1500D20, "is_file"),
    0x64E0990: (0x1629690, "now"),
    0x64E0AE8: (0x5C9B830, "stdio6__print"),
    0x64DF498: (0x141E264, "handle_error"),
    0x64DF480: (0x6355830, "_rjem_malloc"),
    0x64E0A20: (0x1535FD0, "run"),
    0x64E0028: (0x15020F0, "ensure_parent"),
    0x64E0A28: (0x1502B80, "remove_file"),
    0x64E0A00: (0x1502DA0, "move_file"),
    0x64DF9F0: (0x5C87D50, "Once4call"),
    0x64E9260: (0x36F2560, "driftsort_main"),
    0x64DF4C0: (0x1680CAB, "panic_in_cleanup"),
    0x64DF6B8: (0x1680E80, "panic_fmt"),
}
CODE = {
    0x37BE6F0: "StringNt", 0x46DD7F0: "Display",
    0x15B54D0: "BTreeSet", 0x4468E30: "archive4scan",
    0x3D71420: "SpecFromIterNested", 0x41CAE90: "DelayedFormat",
    0x41CA900: "LimitedDisplay", 0x41CA800: "LimitedDisplay",
    0x44DBED0: "Display", 0x37C0160: "4fold", ARGS: "SpecFromIterNested",
    0x15B0450: "Quoter4join", 0x14CCA10: "anyhow5error",
    0x3909C40: "dying_next", 0x4468B70: "archive4mark",
    0x38EB3A0: "EvmCheckpointEntry", 0x392F780: "BTreeMap",
    0x3915CF0: "format_err", 0x4373CF0: "insertion_sort_shift_left",
    0x3D92CC0: "drop_in_place", 0x38FB3B0: "drop_in_place",
    0x43BD910: "do_reserve_and_handle", 0x63F0A50: "_Unwind_Resume",
}
# Every rodata field. Include the NUL on format programs. The other
# literals are length-delimited slices.
LITERALS = {
    0x44DB85: b"4periodic_abci_state_status_base_dir does not exist: \xc0\0",
    0x448B77: b"\xc0\x06/data/\xc0\0",
    0x43AA84: b"\xc0\x01/\xc0\0",
    0x44E8BF: b"\x1b/tmp/evm_state_checkpoints_\xc0\x01_\xc0\x01_\xc0\x04.tar\0",
    0x438F1B: b"\xc0\x1c/data/daily_evm_checkpoints/\xc0\x01/\xc0\x01_\xc0\x04.tar\0",
    0x7A1462: b"%Y-%m-%dT%H:%M:%S%.3fZ",
    0x7A14AB: b"daily evm checkpoint tar already exists, skipping",
    0x435BA3: b"\xc0\n WARN >>> \xc0\x04 @@ \xc0\x11 @@ [target_fln: \xc0\x03]\n\n\0",
    0x7A1478: b"no evm state checkpoints to tar",
    0x43460D: b"\xc0\n WARN >>> \xc0\x04 @@ \xc0\x02\n\n\0",
    0x434739: b"\xc0\x0b/checkpoint\0",
    0x44CA79: b'\x0e--exclude="**/\xc0\x01"\0',
    0x7A14A3: b"tar", 0x7A14A6: b"-C", 0x7A14A8: b"-cf",
    0x7BE2F0: b"capacity overflow",
}
SLICES = {0x646EA00: (0x7A1586, b"periodic_abci_state_statuses"),
          0x646E830: (0x7A1497, b"TAR_COMPLETE")}
LOCATIONS = {
    0x646EA38: (0x44E31F, 219, 20),
    0x63FE278: (0x44E31F, 219, 20),
    0x646E840: (0x434AB0, 514, 35),
    0x647A698: (0x434776, 57, 18),
    0x647A758: (0x43EA6F, 4015, 13),
}
VTABLES = {0x646EA50: (0x38DF5D0, 0x38DB210), 0x63FE250: (0x1568980, 0x155FD80)}
PROGRAM = 0x64F0190
ADDENDS = {PROGRAM+8: 4, PROGRAM+24: 20}
INDIRECT = {
    0x38C416D: ("r12", 0x38C415B), 0x38C41A4: ("r12", 0x38C415B),
    0x38C4AC7: ("r15", 0x38C4AA7), 0x38C4B97: ("r14", 0x38C4B75),
    0x38C4C61: ("rbx", 0x38C4C38),
    0x38C4CCD: ("qword ptr [rcx]", None),
    0x38C4D10: ("qword ptr [rax]", None),
    0x38C4D66: ("qword ptr [rcx]", None),
}


class Objects:
    def __init__(self, path):
        self.funcs, self.data = {}, {}
        for file in sorted(path.glob("libarchive.*.rcgu.o")):
            obj = uw.Object(file.read_bytes())
            for names, sec, off, n in obj.functions():
                for name in names:
                    self.funcs[name] = (obj, sec, off, n)
            for name, kind, sec, off, _ in obj.syms:
                if kind == 1 and sec:
                    self.data.setdefault(obj.text(name), []).append((obj, sec, off))

    def storage(self, obj, symbol):
        _, _, sec, off, _ = obj.syms[symbol]
        if sec:
            return obj, sec, off
        result, = self.data[obj.symbol(symbol)]
        return result

    def text(self, obj, symbol, n, extra=0):
        src, sec, off = self.storage(obj, symbol)
        return src.section(sec)[off+extra:off+extra+n]


def check_pointer(t, va, target):
    require(t.read(va, 8) == bytes(8) and t.relative[va] == target, f"relative {va:#x}")


def check_data(t, objects, obj, symbol, d):
    if d in LITERALS:
        lit = LITERALS[d]
        require(objects.text(obj, symbol, len(lit)) == t.read(d, len(lit)) == lit, f"literal {d:#x}")
        return dict(bytes=lit.hex())
    src, sec, off = objects.storage(obj, symbol)
    block = src.section(sec)[off:]
    fields = src.relocations(sec)
    if d in LOCATIONS or d in SLICES:
        (pointer, (kind, sym, addend)), = fields.items()
        require((pointer, kind) == (off, 1) and block[:8] == bytes(8), "pointer relocation")
        size = int.from_bytes(block[8:16], "little")
        literal = objects.text(src, sym, size, addend)
        if d in SLICES:
            target, expected = SLICES[d]
            check_pointer(t, d, target)
            require(block == t.read(d, 16) and literal == t.read(target, size) == expected, "slice")
            return dict(bytes=block.hex(), string=literal.decode(), pointer=hex(target))
        target, line, column = LOCATIONS[d]
        check_pointer(t, d, target)
        native = t.read(d, 24)
        path = t.read(target, int.from_bytes(native[8:16], "little"))
        require(struct.unpack("<II", native[16:]) == (line, column), "location")
        # The probe has a real distinct source path. Preserve that mismatch.
        if d == 0x646E840:
            require(path == b"l1/src/abci/engine.rs" and literal == b"archive.rs", "move site")
        else:
            require(block == native and path == literal, f"sysroot site {d:#x}")
        return dict(target=[path.decode(), line, column], pointer=hex(target),
                    source=[literal.decode(), *struct.unpack("<II", block[16:])])
    if d in VTABLES or d in (PROGRAM, PROGRAM+8, PROGRAM+24):
        if d in VTABLES:
            base, methods = d, dict(zip((24, 32), VTABLES[d], strict=True))
            require(block[:24] == struct.pack("<QQQ", 0, 8, 8), "closure layout")
        else:
            base, methods = PROGRAM, {0: 0x15689D0}
            require("PROGRAM" in obj.symbol(symbol) and block == bytes(24)+struct.pack("<Q", 3),
                    "program LazyLock")
        require(block == t.read(base, len(block)) and set(fields) == set(methods), "data object")
        edges = []
        for at, target in methods.items():
            check_pointer(t, base+at, target)
            kind, pointer, addend = fields[at]
            name = src.symbol(pointer)
            require(kind == 1 and addend == 0 and "call_once" in name, name)
            edges.append(dict(offset=at, symbol=name, target=hex(target), sha256=sha(t.body(target))))
        return dict(bytes=block.hex(), slots=edges)
    raise ValueError(f"unclassified data {d:#x}")


def extent(t, va):
    native = t.body(va)
    require(sha(native) == SHA_BODY[va], "different extent")
    end = va + len(native)
    overlaps = [v for v, f in t.fdes.items() if v < end and va < f["end"]]
    require(overlaps == [va], "FDE overlap")
    insns = t.disassemble(va, native)
    return native, insns, operands(insns, va, end)


def targets(t, va, insns, refs):
    other = {i.address: i.op_str for i in insns if i.mnemonic == "call" and i.size < 5}
    expect = INDIRECT if va == OWNER else {}
    require(other == {k: v[0] for k, v in expect.items()}, "indirect calls")
    bound = {i.address: (i, v) for i, v in refs.values()}
    for reg, site in expect.values():
        if site is None:
            continue
        insn, d = bound[site]
        require(insn.mnemonic == "mov" and insn.op_str.startswith(reg+", ") and
                d == (0x64DF6E8 if reg == "r12" else 0x64DF4A0), "indirect edge")
    return {hex(k): [r, hex(at) if at else None] for k, (r, at) in expect.items()}


def check_caller(t):
    base = 0x4D98C40
    b = t.body(base)
    insns = t.disassemble(base, b)
    refs = operands(insns, base, base+len(b))
    call, = [(i, v) for i, v in refs.values() if i.address == 0x4D98CAB]
    require(call[0].mnemonic == "call" and call[1] == 0x64E9540, "maintenance caller")
    check_pointer(t, call[1], OWNER)
    check_pointer(t, 0x64F06C0, 0x17785F0)
    require(t.read(0x64F06C0, 88) == bytes(80)+struct.pack("<Q", 3), "config LazyLock")
    # An existing independent placed Rust rebuild of the filtered join also
    # names this owner as a caller. Do not register its bytes a second time.
    join = HERE.parent / "RE-012-node115-startup-join-15b0450/bodies.bin"
    require(join.read_bytes()[:469] == t.body(0x15B0450), "filtered shlex dependency")
    return dict(start=base, sha256=sha(b), call=hex(call[0].address), got=hex(call[1]))


def check_helper(t, objects, name, dest):
    if dest == 0x63F0A50:
        require(t.section(dest)["name"] == ".plt" and name == "_Unwind_Resume", "resume")
        return dict(kind="PLT")
    native = t.body(dest)
    info = dict(length=len(native), target_sha256=sha(native))
    if name not in objects.funcs:
        info.update(kind="external")
        return info
    obj, sec, off, n = objects.funcs[name]
    body = obj.section(sec)[off:off+n]
    info.update(kind="compiled", source_length=n, source_sha256=sha(body))
    if n == len(native):
        rels = [dict(offset=pos-off, kind=k, addend=a) for pos, (k, _, a)
                in sorted(obj.relocations(sec).items()) if off <= pos < off+n]
        diff = compare(body, native, rels)
        info.update({k: v for k, v in diff.items() if "offsets" not in k})
    return info


def audit_func(t, image, objects, va, name, helpers):
    native, insns, refs = extent(t, va)
    obj, sec, pos, size = objects.funcs[name]
    code, spans = obj.body(sec, pos, size)
    require(pos == 0 and size == len(obj.section(sec)) == len(native), "whole function")
    rels = sorted(obj.relocations(sec).items())
    require(list(refs) == [p for p, _ in rels] and
            spans == tuple((p, 4) for p, _ in rels), "operand coverage")
    rows, bindings = [], []
    local = {}
    placed = bytearray(code)
    for p, (kind, sym, addend) in rels:
        inst, dest = refs[p]
        symbol = obj.symbol(sym)
        expected = 9 if dest in GOT else 4 if inst.mnemonic == "call" else 2
        require(kind == expected and addend == ADDENDS.get(dest, -4) and
                code[p:p+4] == bytes(4), f"field {p:#x} {kind} {addend}")
        rows.append(dict(offset=p, width=4, kind=kind, addend=addend))
        link = dict(site=hex(inst.address), destination=hex(dest), symbol=symbol)
        if dest in GOT or dest in CODE:
            pointed, token = GOT[dest] if dest in GOT else (dest, CODE[dest])
            require(token in symbol, f"{pointed:#x} expected {token} in {symbol}")
            if dest in GOT:
                check_pointer(t, dest, pointed)
                link["relative"] = hex(pointed)
            if dest != 0x64E0918 and hex(pointed) not in helpers:
                helpers[hex(pointed)] = dict(symbol=symbol, **check_helper(t, objects, symbol, pointed))
            if dest != 0x64E0918:
                require(helpers[hex(pointed)]["symbol"] == symbol, f"multiple helpers {dest:#x}")
        else:
            data = check_data(t, objects, obj, sym, dest)
            require(data == local.setdefault(hex(dest), data), f"changed data {dest:#x}")
        bindings.append(link)
        # Place each operand independently at its audited target. One copy
        # of the Once location in this object corresponds to two in #115.
        origin = PROGRAM if dest in ADDENDS else dest
        struct.pack_into("<i", placed, p, origin+addend-va-p)
    require(placed == native, f"destination readback {va:#x}")
    diff = compare(code, native, rows)
    frame, target = obj.frame(sec, pos), image.frame(va)
    require(not uw.differences(frame, target) and frame["personality"] == "rust_eh_personality",
            f"unwind {va:#x}")
    peers = [a for a, f in t.fdes.items() if f["end"]-a == size]
    hits = [a for a in peers if compare(code, t.body(a), rows)["relocation_qualified"]]
    require(hits == [va] and diff["relocation_qualified"], "uniqueness")
    measures = (size, diff["raw_equal_bytes"], diff["equal_non_relocation_bytes"],
                len(frame["sites"]), len(peers))
    require(measures == METRICS[va], f"results {measures}")
    result = dict(start=va, end=va+size, name=name, fde=t.fdes[va], instructions=len(insns),
                  source_body_sha256=sha(code), target_body_sha256=sha(native), placed_sha256=sha(placed),
                  relocations=rows, bindings=bindings, indirect=targets(t, va, insns, refs), data=local,
                  source_unwind=frame, target_unwind=target, unwind_differences=[],
                  comparison=diff, peers=peers, hits=hits)
    return code, result


def controls(t, va, code, result):
    rows = result["relocations"]
    native, _, refs = extent(t, va)
    fields = {r["offset"]+i: r["offset"] for r in rows for i in range(4)}
    for at in range(len(code)):
        changed = bytearray(native)
        changed[at] ^= 1
        passed = compare(code, changed, rows)["relocation_qualified"]
        require(passed == (at in fields), f"code mutation {at}")
        if passed:
            p = fields[at]
            i, d = refs[p]
            # Re-decode only the affected instruction at its original PC.
            before = i.address-va
            insn, = t.disassemble(i.address, changed[before:before+i.size])
            require(operands([insn], 0, 0)[va+p][1] != d, "masked operand mutation")
    frame = result["source_unwind"]
    for key in ("cie", "cfa", "lsda"):
        bad = bytearray(frame[key])
        bad[-1] ^= 1
        require(uw.differences(dict(frame, **{key: bytes(bad)}), result["target_unwind"]) ==
                [key], f"unwind mutation {key}")
    require(uw.differences(dict(frame, range=len(code)-1), result["target_unwind"]) == ["range"],
            "range mutation")
    print(f"{va:#x} rejected {len(code)-len(fields)} code and {len(fields)} operand mutations,"
          " CIE, CFA, LSDA, extent", flush=True)


def capture(t, image, objects):
    helpers = {}
    owner, first = audit_func(t, image, objects, OWNER, "archive", helpers)
    label, = [binding["symbol"] for binding in first["bindings"]
              if binding["site"] == "0x38c4985" and binding["destination"] == hex(ARGS)]
    args, second = audit_func(t, image, objects, ARGS, label, helpers)
    first["source_offset"], second["source_offset"] = 0, len(owner)
    for dest in (0x3D71420, 0x37C0160, 0x4373CF0, 0x36F2560, 0x150CE90, 0x4468B70,
                 0x14CCA10, 0x43BD910, ARGS):
        require(helpers[hex(dest)]["relocation_qualified"], f"helper {dest:#x}")
    return owner+args, dict(records=[first, second], helpers=helpers)


def inputs():
    probe = "research/work-items/RE-009-node115-abci-maintenance-identity/probe"
    copy = "research/work-items/RE-009-node115-restore-directory-copy"
    path = HERE.relative_to(ROOT)
    paths = [path/"probe.rs", path/"deps.rs", path/"build.sh",
             f"{probe}/Cargo.toml", f"{probe}/Cargo.lock", f"{copy}/files.rs", f"{copy}/Cargo.lock",
             "src/node115-db/src/db_home/checkpoint.rs",
             "src/node115-base/src/liner_date.rs", "src/node115-base/src/limited_display.rs",
             "src/node115-abci/src/engine/archive_marker.rs", "src/node115-abci/src/engine/evm_checkpoint.rs"]
    return {str(p): sha((ROOT / p).read_bytes()) for p in paths}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", required=True, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, "different target")
    print("node #115", SHA, flush=True)
    image = uw.Image(t.data, uw.TARGET_NAMES)
    raw, doc = capture(t, image, Objects(args.objects / "first"))
    require((raw, doc) == capture(t, image, Objects(args.objects / "second")), "two-build drift")
    doc.update(target_sha256=SHA, caller=check_caller(t), inputs=inputs())
    print("two fresh builds agree on both functions, data, helpers and frames", flush=True)
    for result in doc["records"]:
        va, offset = result["start"], result["source_offset"]
        diff = result["comparison"]
        print(hex(va), "raw", diff["raw_equal_bytes"], "outside RELA", diff["equal_non_relocation_bytes"],
              "placed", diff["bytes"], "fields", dict(Counter(r["kind"] for r in result["relocations"])),
              "LSDA sites", len(result["target_unwind"]["sites"]), "unwind differences", result["unwind_differences"],
              "equal size FDEs", len(result["peers"]), "hits", list(map(hex, result["hits"])), flush=True)
        controls(t, va, raw[offset:offset+diff["bytes"]], result)
    wrong = Objects(args.objects / "unquoted")
    obj, sec, off, size = wrong.funcs["archive"]
    bad = obj.section(sec)[off:off+size]
    require(bad == raw[:size], "quote control changed code")
    pos, = [row["offset"] for row, edge in zip(doc["records"][0]["relocations"],
             doc["records"][0]["bindings"], strict=True) if edge["destination"] == "0x44ca79"]
    sym = obj.relocations(sec)[pos][1]
    literal = b"\x0d--exclude=**/\xc0\0"
    require(wrong.text(obj, sym, len(literal)) == literal, "stripped quote control")
    try:
        check_data(t, wrong, obj, sym, 0x44CA79)
    except ValueError as exc:
        require(str(exc) == "literal 0x44ca79", "unexpected control error")
    else:
        raise ValueError("quote control passed")
    doc["unquoted"] = dict(body_sha256=sha(bad), program=literal.hex(), rejected_at="0x44ca79")
    print("removed quotes left all 4350 code bytes unchanged, rejected data at 0x44ca79")
    print("helper comparisons", sum(x.get("relocation_qualified", False) for x in doc["helpers"].values()),
          "qualified of", len(doc["helpers"]), "distinct code or PLT destinations")
    for name, output in [("bodies.bin", raw), ("census.json", (json.dumps(
            doc, default=bytes.hex, separators=(",", ":"))+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(output)
        require(output == path.read_bytes(), "changed "+name)
        print(name, sha(output))


if __name__ == "__main__":
    main()
