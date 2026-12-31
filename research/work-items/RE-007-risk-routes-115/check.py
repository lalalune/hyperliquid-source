# SPDX-License-Identifier: MIT
"""Two-object RE-007 #3916 comparison against node #115. No linking or target execution."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs

import callees
sys.path[:0] = ["tools", "research/work-items/RE-007-risk-spot-route-twins",
                "research/work-items/RE-007-risk-spot-routes"]
import byte_progress as bp
import check_routes as inline
import compare as twins
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HERE = Path(__file__).resolve().parent
SOURCE = (HERE / "route.rs").relative_to(Path.cwd()).as_posix()
TRAIT = "l1/src/spot_clearinghouse/cl_trait.rs"
LOCATIONS = {
    "ordinary_loc": (TRAIT, 637, 28),
    "reset_loc": (TRAIT, 626, 41),
    "bounds_loc": ("l1/src/spot_meta.rs", 590, 25),
}


def cases():
    common = ["pre", "plan", "ordinary_loc", "normal", "adjust"]
    for va, prefix, _, normal, callers in twins.CASES:
        roles = common + ["reset_loc", "reset", "bounds_loc", "panic_bounds_check", "extra", "_Unwind_Resume"]
        dest = [0x2bb33a0, 0x2bb2ec0, 0x642d258, normal, 0x2c31c70, 0x642d240,
                0x2c74c60, 0x642d210, 0x64df620, 0x22fd980, 0x63f0a50]
        yield va, prefix, None, callers, list(zip(roles, dest, strict=True))
    for row in inline.ROWS:
        roles = common + ["restrict", "reset_loc", "report", "bounds_loc", "panic_bounds_check",
                          "attempt", "_Unwind_Resume", "panic_in_cleanup", "extra", "_Unwind_Resume"]
        _, suffix, va, _, *callers = row
        yield (va, 0 if suffix.endswith("p") else 16, suffix.startswith("s"), callers,
               list(zip(roles, inline.destinations(row), strict=True)))


def functions(folder):
    result = {}
    for path in sorted(folder.glob("route.route.*.rcgu.o")):
        obj = u.Object(path.read_bytes())
        for names, sec, off, n in obj.functions():
            for name in names:
                result.setdefault(name, []).append((obj, sec, off, n))
    return result


def body(units, name, local=None):
    # Local copies of Extra drop glue can coexist in multiple codegen units.
    # A section relocation selects only the copy in the caller's object.
    (row,) = [r for r in units[name] if local is None or r[:3] == local]
    obj, sec, off, n = row
    assert off == 0 and n == len(obj.section(sec))
    return obj, sec, obj.section(sec)


def loc(t, place, obj, idx, role, separate):
    va = int(t.slots[place], 16)
    off = t._offset(".data.rel.ro", place)
    pos = t._offset(".rodata", va)
    n, line, col = struct.unpack_from("<QII", t.data, off+8)
    target = (t.data[pos:pos+n].decode(), line, col)
    assert target == LOCATIONS[role]
    _, _, sec, start, _ = obj.syms[idx]
    assert obj.section_name(sec).startswith(".data.rel.ro.")
    assert start == 0 and len(obj.section(sec)) == 24
    (k, (ty, sym, add)), = obj.relocations(sec).items()
    assert (k, ty, add) == (0, 1, 0)
    _, _, file_sec, pos, _ = obj.syms[sym]
    n, line, col = struct.unpack_from("<QII", obj.section(sec), 8)
    source = (obj.section(file_sec)[pos:pos+n].decode(), line, col)
    assert source == (SOURCE, *{
        "ordinary_loc": (318, 13), "reset_loc": (301, 50) if separate else (304, 31), "bounds_loc": (310, 28)
    }[role])
    return dict(node_file_va=hex(va), target_location=target, source_location=source)


def extra(t, place, obj, sec, code):
    # This destructor was previously covered. Check it here without registering another window.
    raw = t.body(place, 67)
    assert len(code) == t.fdes[place]["end"]-place == 67
    assert not u.differences(obj.frame(sec, 0), t.frame(place))
    fields = []
    for k, (kind, idx, add) in sorted(obj.relocations(sec).items()):
        assert (kind, obj.symbol(idx), add) == (9, "_rjem_sdallocx", -4)
        assert code[k:k+4] == bytes(4) and twins.dest(raw, place, k) == 0x64df4a0
        fields.append(dict(offset=k, kind=kind, width=4, addend=add))
    assert [f["offset"] for f in fields] == [30, 61] and t.slots[0x64df4a0] == "0x635de30"
    stats = bp.compare(code, raw, fields)
    assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == (59 if place == 0x22fd980 else 61)
    return dict(source=twins.sha(code), target=twins.sha(raw), comparison=stats)


def referent(t, units, obj, idx, role, place, kind, separate):
    name = obj.symbol(idx)
    if role in LOCATIONS:
        assert kind == 2
        return loc(t, place, obj, idx, role, separate)
    if role in ("report", "panic_bounds_check", "panic_in_cleanup"):
        assert kind == 9 and t.slots[place] == hex(inline.SLOTS[place])
        assert name == "report" if role == "report" else name.endswith(str(len(role)) + role)
        return dict(slot_target=t.slots[place])
    assert kind == 4
    if role == "_Unwind_Resume":
        assert name == role and place == 0x63f0a50
        return dict(plt_slot="0x64ee178")
    if role == "extra":
        assert "drop_in_place$LT$route..Extra$GT$" in name
    elif role == "attempt":
        assert ("drop_in_place$LT$core..result..Result$LT$core..result..Result$LT$route..Receipt"
                "$C$route..Failure$GT$$C$u8$GT$$GT$") in name
    else:
        assert re.fullmatch(rf"_ZN5route{len(role)}{role}17h[0-9a-f]{{16}}E", name)
    _, _, local_sec, local_off, _ = obj.syms[idx]
    local = (obj, local_sec, local_off) if local_sec else None
    helper, sec, code = body(units, name, local)
    result = dict(target_length=t.fdes[place]["end"]-place, source_length=len(code))
    if role == "extra":
        result.update(extra(t, place, helper, sec, code))
    elif role == "attempt":
        assert len(code) == 257 and result["target_length"] == 32
    else:
        assert len(code) != result["target_length"]
    return result


def check_bytes(va, code, raw, fields, expected):
    # Never place, rewrite or patch a source byte. Check the target displacement
    # against its pinned callee/slot separately from the compiler's zero field.
    assert len(code) == len(raw)
    pos = 0
    for field, (k, ty, name, dest) in zip(fields, expected, strict=True):
        assert field == dict(offset=k, width=4, kind=ty, addend=-4, symbol=name)
        assert pos <= k <= len(raw)-4
        assert raw[pos:k] == code[pos:k] and code[k:k+4] == bytes(4)
        assert twins.dest(raw, va, k) == dest
        pos = k+4
    assert code[pos:] == raw[pos:]


def reject(fn, *args):
    try:
        fn(*args)
    except (AssertionError, ValueError):
        return
    raise AssertionError(f"negative control passed: {fn.__name__}")


def controls(va, code, raw, fields, expected):
    for i in range(len(code)):
        for original in (raw, code):
            bad = bytearray(original)
            bad[i] ^= 1
            if original is raw:
                reject(check_bytes, va, code, bad, fields, expected)
            else:
                reject(check_bytes, va, bad, raw, fields, expected)
    for j, field in enumerate(fields):
        edits = dict(offset=field["offset"]+1, width=3, addend=-3, kind=0,
                     symbol=fields[j-1]["symbol"])
        for key, value in edits.items():
            change = fields.copy()
            change[j] = {**field, key: value}
            reject(check_bytes, va, code, raw, change, expected)
        for i in range(field["offset"], field["offset"]+4):
            bad = bytearray(raw)
            bad[i] ^= 1
            assert bp.compare(code, bad, fields)["relocation_qualified"]
    reject(check_bytes, va, code[:-1], raw, fields, expected)
    reject(check_bytes, va, code, raw, fields[:-1], expected)
    return dict(node_bytes=len(raw), source_bytes=len(code), field_edits=5*len(fields),
                masked_bytes_requiring_dest_check=4*len(fields), truncations=2)


def check(t, case, folder, offset):
    va, prefix, short, callers, roles = case
    separate = short is None
    units = functions(folder)
    obj, sec, code = body(units, "route")
    end = t.fdes[va]["end"]
    assert end-va == len(code) == (1198 if separate else 1137)
    raw = t.body(va, end-va)
    node, rust = twins.decode(raw), twins.decode(code)
    assert len(node) == len(rust) == (235 if separate else 227)
    nf, of = t.frame(va), obj.frame(sec, 0)
    assert nf["range"] == of["range"] == len(code)
    assert u.cause(of, nf) == ("padding" if separate else "equal")
    assert nf["sites"] == of["sites"]
    for lo, pc in callers:
        src = t.body(lo, t.fdes[lo]["end"]-lo)
        call = next(i for i in twins.md.disasm(src, lo) if i.address >= pc)
        assert call.address == pc and call.bytes[0] == 0xe8 and call.operands[0].imm == va
    projection = twins.projection(node, prefix, True)
    assert projection == twins.projection(rust, prefix, True)
    reject(twins.projection, rust, 16-prefix, True)
    assert inline.branches(node) == inline.branches(rust)
    if separate:
        paths, pads = twins.routes(node, nf, True)
        assert (paths, pads) == twins.routes(rust, of, True)
        cfg = dict(normal_paths=len(paths), protected_calls=pads)
    else:
        assert inline.branches(node) == inline.BRANCHES
        assert inline.projection(node, short) == inline.projection(rust, short)
        reject(inline.projection, rust, not short)
        cfg = dict(state_offset=0xb78 if short else 0x16e8)
    fields, references, expected = [], [], []
    for (i, off, ty), (j, k, kind), (p, rel), (role, place) in zip(
            twins.references(node), twins.references(rust), sorted(obj.relocations(sec).items()), roles, strict=True):
        rt, idx, add = rel
        assert off == k == p == i.address + i.size - 4 == j.address + j.size - 4
        assert i.address == j.address and i.mnemonic == j.mnemonic and ty == kind == rt
        assert (j.imm_size if kind == 4 else j.disp_size) == (i.imm_size if kind == 4 else i.disp_size) == 4
        info = referent(t, units, obj, idx, role, place, rt, separate)
        name = obj.symbol(idx)
        fields.append(dict(offset=p, width=4, kind=rt, addend=add, symbol=name))
        references.append(dict(pc=hex(va+i.address), role=role, destination=hex(place),
                               node_displacement=raw[p:p+4].hex(), **info))
        expected.append((off, ty, name, place))
    check_bytes(va, code, raw, fields, expected)
    stats = bp.compare(code, raw, fields)
    assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == (1160 if separate else 1086)
    assert stats["relocation_bytes"] == (44 if separate else 60)
    record = dict(start=va, end=end, callers=callers, symbol="route", source_offset=offset,
                  source_length=len(code), source_body_sha256=twins.sha(code), target_body_sha256=twins.sha(raw),
                  relocations=fields, references=references, comparison=stats, node_frame=nf, object_frame=of,
                  unwind=u.cause(of, nf), branches=inline.branches(node), prefix=prefix, projection=projection, **cfg)
    return code, raw, record, expected


def export(name, data, write):
    if write:
        (HERE/name).write_bytes(data)
    assert (HERE/name).read_bytes() == data


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("builds", type=Path)
    ap.add_argument("--write", action="store_true")
    opts = ap.parse_args()
    t = u.load_target()
    print("node #115", u.SHA256, "capstone", cs.__version__)
    print("route.rs", twins.sha(Path(SOURCE).read_bytes()))
    callees.check(t)
    blob, rows = b"", []
    for case in cases():
        va = case[0]
        folder = opts.builds / f"{va:x}"
        first, second = [check(t, case, folder / name, len(blob)) for name in ("a", "b")]
        assert first == second
        code, raw, record, expected = first
        fields = record["relocations"]
        record["rejected"] = controls(va, code, raw, fields, expected)
        print(f"{va:#x}", "builds a=b", record["unwind"], record["comparison"])
        print("callers", [(hex(lo), hex(pc)) for lo, pc in record["callers"]])
        print("projection", record["projection"], "rejected", record["rejected"])
        for rel, ref in zip(fields, record["references"], strict=True):
            print(rel, ref)
        print("object", code.hex())
        print("target", raw.hex())
        rows.append(record)
        blob += code
    totals = bp.summarize([r["comparison"] for r in rows])
    assert totals == dict(bytes=6944, raw_equal_bytes=6664, relocation_bytes=328, non_relocation_bytes=6616,
                          equal_non_relocation_bytes=6616, windows=6, raw_equal_windows=0,
                          relocation_qualified_windows=6)
    print("totals", totals, "bodies.bin", twins.sha(blob))
    result = dict(target="node115", target_sha256=u.SHA256, totals=totals, records=rows)
    export("bodies.bin", blob, opts.write)
    export("records.json", (json.dumps(result, indent=2, default=bytes.hex, sort_keys=True) + "\n").encode(), opts.write)


if __name__ == "__main__":
    main()
