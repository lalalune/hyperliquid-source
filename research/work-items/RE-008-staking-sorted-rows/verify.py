"""Static row-constructor comparison, ELF VAs, node #115 only."""
import argparse
import capstone
import difflib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-staking-json-state"))
from census import masks, sha, state, tracker, visitors

QUEUE, USERS = 0x2d9e2f0, 0x2da69a0
PATHS = {
    QUEUE: [(0x182ac30, 0x182b9a5), (0x1b9b820, 0x1b9b9d6),
            (0x1962530, 0x1962665), (0x27975b0, 0x279775c)],
    USERS: [(0x182ac30, 0x182b7ab), (0x1ad4790, 0x1ad4b30),
            (0x1bbbce0, 0x1bbbe15), (0x27b20f0, 0x27b2346)],
}
DIRECT = {
    QUEUE: [0x24cfce0, 0x26c83c0, 0x2328e00, 0x23b2350, 0x2ddf910, 0x2de4e50],
    USERS: [0x2470ac0, 0x23b79b0, 0x24cf170, 0x26c7130, 0x2de89d0, 0x2dec490, 0x2303500],
}
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
SLOTS = {QUEUE: [FREE, 0x64e81b0],
         USERS: [FREE, FREE, 0x64e8408, PANIC, PANIC, FREE, PANIC]}


def edges(t, a):
    path = []
    for (caller, site), (dst, _) in zip(PATHS[a], PATHS[a][1:] + [(a, None)], strict=True):
        q = tracker.instructions(t, caller)[site]
        assert q.bytes[0] == 232 and int(q.op_str, 16) == dst
        path.append([hex(caller), hex(site), q.bytes.hex(), hex(dst)])
    return path


def objects(folder):
    out = {}
    for file in sorted(folder.glob("probe.*.o")):
        if file.name.startswith(("probe.probe.", "probe.types.")):
            obj = state.Obj(file)
            for fn in obj.funcs:
                out[fn[0]] = obj, fn
    return out


def root(functions, a):
    kind = "10Withdrawal" if a == QUEUE else "14UserDelegation"
    pair, = [pair for n, pair in functions.items()
             if n.startswith("_RNvM") and "16from_unique_rows" in n and kind in n and n.endswith("5probe")]
    return pair


def resolve(functions, obj, sym):
    if sym["st_shndx"] == "SHN_UNDEF":
        return functions.get(sym.name)
    return next(((obj, f) for f in obj.funcs if f[3] == sym["st_shndx"] and f[4] == sym["st_value"]), None)


def frame(t, a, obj, section):
    if a != 0x25013a0:
        return visitors.unwind(t, a, obj, section)
    # Four extra DW_CFA_nop bytes at the very end of this object's FDE.
    fde = 0x111cba0
    native = t.read(fde, 80)
    assert visitors.rel(t, fde + 8) - 4 == a and int.from_bytes(native[:4], "little") == 76
    eh, = [j for j, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    x, = [x for x, (k, s, d) in obj.relocs[eh].items()
          if k == 2 and s["st_shndx"] == section and d == 0]
    src = obj.bytes(eh)[x-8:x+76]
    assert int.from_bytes(src[:4], "little") == 80
    assert src[12:17] == native[12:17] == struct.pack("<IB", 418, 4)
    assert src[21:] == native[21:] + bytes(4)
    k, sym, add = obj.relocs[eh][x+9]
    j = sym["st_shndx"]
    assert k == 2 and sym["st_value"] + add == 0 and not obj.relocs.get(j)
    lsda = visitors.rel(t, fde + 17) - 4
    table = obj.bytes(j)
    assert table and t.read(lsda, len(table)) == table
    return dict(fde=hex(fde), cfi=native[21:].hex(), extra_nops=4, lsda=hex(lsda), table=table.hex())


def helper(t, functions, seen, a, pair, depth):
    if not pair or a in seen or not 0x1400000 <= a < 0x2feb3b0:
        return
    obj, (name, code, fields, section, offset) = pair
    assert offset == 0 and a in t.fde
    native = t.read(a, t.fde[a]-a)
    rows = masks(fields, code)
    equal = visitors.matches(code, native, rows)
    rec = dict(symbol=name, source_bytes=len(code), native_bytes=len(native),
               source_sha256=sha(code), native_sha256=sha(native), fields=rows, equal=equal)
    rec["body"] = code
    seen[a] = rec
    if not equal:
        return
    rec["raw_equal"] = sum(x == y for x, y in zip(code, native, strict=True))
    rec["unwind"] = frame(t, a, obj, section)
    assert not visitors.matches(code[:-1], native, rows)
    assert not visitors.matches(bytes([code[0] ^ 1]) + code[1:], native, rows)
    for j, (x, k, sym, _) in enumerate(fields):
        assert not visitors.matches(code, native, rows[:j]+rows[j+1:])
        dst = visitors.rel(t, a+x)
        target = t.rel.get(dst) if k == 9 else dst
        rows[j].update(symbol=sym.name or obj.sections[sym["st_shndx"]].name, destination=hex(dst))
        if k == 9 and target:
            rows[j]["pointee"] = hex(target)
        if depth < 2 and target:
            helper(t, functions, seen, target, resolve(functions, obj, sym), depth+1)


def differences(native, code):
    # Diagnostics only. Retain all memory operands and registers, suppress
    # PC-relative destinations, which are recorded separately.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def listing(body):
        ops = list(md.disasm(body, 0))
        assert ops[-1].address + ops[-1].size == len(body)
        return [(q.address, q.mnemonic if q.mnemonic.startswith("j") or q.bytes[0] == 232
                 else q.mnemonic + " " + q.op_str.split("[rip")[0].rstrip()) for q in ops]

    left, right = listing(native), listing(code)
    match = difflib.SequenceMatcher(None, [q for x, q in left], [q for x, q in right], autojunk=False)
    return [dict(native=left[i:j], built=right[k:l]) for tag, i, j, k, l in match.get_opcodes()
            if tag != "equal"]


def compare(t, functions, control, a, seen, blob):
    obj, (name, code, fields, section, pos) = root(functions, a)
    negative = root(control, a)[1][1]
    end = t.fde[a]
    native = t.read(a, end-a)
    sizes = (415, 453, 459) if a == QUEUE else (587, 589, 589)
    assert (len(native), len(code), len(negative)) == sizes and negative != code
    assert pos == 0 and t.read(end, 1) == b"\xcc"
    ins = tracker.instructions(t, a)
    checks = [(q.address-a, q.op_str) for q in ins.values() if q.mnemonic == "cmp"]
    assert {arg for _, arg in checks} >= {"r12, 2", "r12, 0x15", "r12, 0x40"}
    if a == QUEUE:
        assert checks[3:6] == [(0xca, "esi, ecx"), (0xd1, "esi, dword ptr [rax - 4]"),
                               (0xd9, "esi, dword ptr [rax]")]
        assert all(ins[a+x].op_str == "0x2d9e3a8" for x in (0xcc, 0xd4, 0xdb))
        assert ins[a+0xbb].op_str == "rax, 0x28"
    else:
        assert ins[a+0x64].op_str == "rcx, 0x38"
        assert [q.address-a for q in ins.values() if q.mnemonic == "pcmpeqb"] == [0x56, 0x68]
        assert ins[a+0x74].op_str == "edx, 0xffff" and ins[a+0xdd].op_str == "rbp"
    direct = [int(q.op_str, 16) for q in ins.values() if q.bytes[0] == 232]
    assert [x for x in direct if x != RESUME] == DIRECT[a]
    slots = [visitors.rel(t, q.address+q.size-4) for q in ins.values() if "rip" in q.op_str]
    assert slots == SLOTS[a]
    assert t.rel[FREE] == 0x635de30 and t.rel[PANIC] == 0x1680cab
    assert t.rel[0x64e81b0] == 0x36f3160 and t.rel[0x64e8408] == 0x36f1850
    source = []
    todo = iter(DIRECT[a])
    for x, k, sym, add in fields:
        assert add == -4 and code[x:x+4] == bytes(4)
        pair = resolve(functions, obj, sym)
        label = sym.name or pair[1][0]
        if k == 4:
            dst = RESUME if label == "_Unwind_Resume" else next(todo)
            if dst != RESUME:
                assert pair
                helper(t, functions, seen, dst, pair, 0)
        else:
            assert k == 9
            if "14driftsort_main" in label:
                dst = slots[1 if a == QUEUE else 2]
                assert pair and pair[1][0] == label
            else:
                assert label == "_rjem_sdallocx" or "panic_in_cleanup" in label
                dst = FREE if label == "_rjem_sdallocx" else PANIC
        source.append([x, k, label, hex(dst)])
    assert next(todo, None) is None
    diff = differences(native, code)
    control_diff = differences(native, negative)
    if a == QUEUE:
        assert len(diff) == 1 and not diff[0]["native"] and len(diff[0]["built"]) == 11
        assert diff[0]["built"][0][0] == 0x18d
        assert len(control_diff) > 1
    else:
        assert len(diff) > 1 and len(control_diff) > len(diff)
    hdr = t.sec[".eh_frame_hdr"][0]
    entry, fde = struct.unpack("<ii", t.read(hdr + 12 + t.starts.index(a)*8, 8))
    fde += hdr
    assert entry + hdr == a == visitors.rel(t, fde + 8) - 4
    assert struct.unpack("<I", t.read(fde + 12, 4))[0] == end-a
    rec = dict(fde=hex(fde), start=a, end=end, label="withdrawal queue" if a == QUEUE else "nested delegations",
               path=edges(t, a), checks=checks, direct=direct, slots=slots, symbol=name,
               source_offset=len(blob), source_length=len(code), source_body_sha256=sha(code),
               target_body_sha256=sha(native), control_length=len(negative), control_sha256=sha(negative),
               source_edges=source, differences=diff, control_differences=control_diff)
    blob.extend(code)
    return rec


def build(t, folder, control):
    functions = objects(folder)
    blob = bytearray()
    seen = {}
    records = [compare(t, functions, control, a, seen, blob) for a in PATHS]
    helpers = bytearray()
    for addr, r in sorted(seen.items()):
        r["offset"] = len(helpers)
        helpers.extend(r.pop("body"))
    report = dict(sha256=state.SHA, records=records, helpers={hex(a): r for a, r in sorted(seen.items())})
    return report, blob, helpers


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("control", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = state.Target()
    controls = objects(args.control)
    report, bodies, helpers = build(target, args.first, controls)
    assert (report, bodies, helpers) == build(target, args.second, controls)
    print(state.SHA, "two builds agree")
    for record in report["records"]:
        print(hex(record["start"]), record["label"], record["end"] - record["start"],
              "target", record["source_length"], "source", record["control_length"], "control")
    gaps = {a for a, r in report["helpers"].items() if not r["equal"]}
    assert gaps == {"0x1d020b0", "0x2470ac0", "0x2303500"} and len(report["helpers"]) == 31
    for address, row in report["helpers"].items():
        print(address, row["native_bytes"], row["source_bytes"], row["equal"], row.get("raw_equal", "-"))
    for file, data in [("census.json", (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()),
                       ("bodies.bin", bodies), ("helpers.bin", helpers)]:
        path = HERE / file
        if args.write:
            path.write_bytes(data)
        assert path.read_bytes() == data
        print(file, sha(data))
