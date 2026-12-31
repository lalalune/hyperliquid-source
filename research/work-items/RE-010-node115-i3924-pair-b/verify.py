#!/usr/bin/env python3
"""RE-010 #3924. Rebuild the three differing router unwind records, static only."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import Object, parse_lsda, require, sections, trimmed

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WORK = ROOT / "work/i3924-pair-b"
RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1"]
# Start, .eh_frame_hdr entry, FDE, LSDA, one external direct caller, jump table.
ROWS = [
    (0x54a2f90, 0xc6f1ac, 0x1353710, 0x3ab6c0, 0x55f4abb, 0x92671c),
    (0x54a3a00, 0xc6f1b4, 0x1353764, 0x3ab6e4, 0x55f50b4, 0x92688c),
    (0x55faa80, 0xc70514, 0x135ef9c, 0x3b65e4, 0x551d1e4, 0x927c78),
]
CIE, SLOT = 0x103d604, 0x64efa28
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(path, variant):
    def source(name):
        return (HERE.parent / ("RE-010-node115-" + name)).read_text()

    # Combine the two registered text harnesses in one codegen unit.
    roots, code, slots = [source("dispatch-switches-aligned/" + f + ".rs")
                          for f in ("roots", "dispatch_aligned", "slots")]
    roots = roots.replace("28 spot_user(arg0: u32)", "28 spot_user(arg0: &u32)")
    code = code.replace("28 SpotUser(u32) => spot_user(arg0: u32) |v| (*v)",
                        "28 SpotUser(u32) => spot_user(arg0: &u32) |v| (v)")
    roots = roots.replace("0xb9a - 0x6c", "0xb9a + 0xb70 - 0x6c")
    i = code.index("                (if c.mode() == 3 {", code.index("Action::CUserModify(v) => {"))
    j = code.index("\n            }\n            Action::ReassessFees", i)
    code = code[:i] + "                modify(c, user, v)" + code[j:] + "\n" + source("router-mode-guard/modify.rs")
    if variant != "stub":
        i = roots.index("#[inline(never)]\nfn elapsed(")
        j = roots.index("impl<const T: bool> Timing", i)
        roots = roots[:i] + source("dispatch-switches/unwind/elapsed.rs") + roots[j:]
    if variant == "outer":  # Change emission order, leaving function bodies intact.
        code, roots = (x.replace("central", "outer") for x in (code, roots))
    path.mkdir()
    files = {"roots.rs": roots, "dispatch_aligned.rs": code, "slots.rs": slots}
    for name, contents in files.items():
        (path / name).write_text(contents)
    for args in (["--crate-type=rlib", "slots.rs", "-o", "libslots.rlib"],
                 ["--extern", "slots=libslots.rlib", "roots.rs", "--crate-type=bin", "--emit=obj", "-o", "roots.o"]):
        subprocess.run(RUST + args, cwd=path, check=True)
    obj = Object((path / "roots.o").read_bytes())
    return obj, {**{f: sha(t.encode()) for f, t in files.items()}, "roots.o": sha(obj.data)}


def compiled(obj, window, target):
    n = len(target)
    (names, sec, pos, _), = [f for f in obj.functions() if f[3] == n]
    raw = obj.section(sec)
    require(pos == 0 and len(raw) == n and sha(raw) == window["source"]["body_sha256"], "registered body")
    ref = window["relocations"]
    bindings = json.loads((ROOT / ref["path"]).read_text())
    for key in ref["pointer"]:
        bindings = bindings[key]
    rel = obj.relocations(sec)
    require(sorted(rel) == [r["offset"] for r in bindings], "field offsets")
    placed = bytearray(raw)
    for r in bindings:
        at = r["offset"]
        kind, _, add = rel[at]
        require((kind, add, 4) == (r["kind"], r["addend"], r["width"]) and kind in (2, 4, 9), "field")
        dest = int(str(r["target_va"]), 0)
        struct.pack_into("<i", placed, at, dest + add - window["start"] - at)
    require(placed == target, "registry-placed text")
    frame = obj.frame(sec, 0)
    eh, start, end, (cie, _), head = obj._sites[sec, 0]  # Indexed from actual initial_location RELA.
    fde = obj.section(eh)[start:end]
    fields = obj.relocations(eh)
    require(frame["range"] == n and frame["personality"] == "rust_eh_personality", "object frame")
    require([k - start for k in sorted(fields) if start <= k < end] == [8, 17], "FDE fields")
    require([k - head for k in fields if head <= k < head + len(cie)] == [19], "CIE field")
    require(all(fields[k][::2] == (2, 0) for k in (head + 19, start + 8, start + 17)), "PC32+0")
    require(cie[19:23] + fde[8:12] + fde[17:21] == bytes(12), "unplaced PC32 values")
    slot, off = obj.place(fields[head + 19])
    kind, sym, add = obj.relocations(slot)[off]
    require((kind, obj.symbol(sym), add) == (1, "rust_eh_personality", 0), "DW.ref pointer")
    table, off = obj.place(fields[start + 17])
    require(off == 0 and obj.section_name(table) == ".gcc_except_table." + names[0]
            and not obj.relocations(table), "unrelocated LSDA section")
    lsda = obj.section(table)
    require(lsda == frame["lsda"] + bytes(3), "parsed LSDA and alignment")
    return dict(symbol=names[0], body_sha256=sha(raw), raw_equal=sum(x == y for x, y in zip(raw, target)),
                fields=len(rel), eh_offsets=[head, start], cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(),
                parsed_bytes=len(frame["lsda"]), sites=frame["sites"], filters=frame["filters"],
                last=end == len(obj.section(eh))), sec


def exact(source, target):
    require(source == target, "placed metadata mismatch")


def reject(bad, target):
    try:
        exact(bad, target)
    except ValueError:
        return
    raise ValueError("accepted negative control")


def checked(source, target):
    exact(source, target)
    for i in range(len(source)):
        bad = bytearray(source)
        bad[i] ^= 1
        reject(bad, target)
    return len(source)


def place_fde(record, fv, va, lv):
    fde = bytearray.fromhex(record["fde"])
    struct.pack_into("<Ii", fde, 4, fv + 4 - CIE, va - fv - 8)
    struct.pack_into("<i", fde, 17, lv - fv - 17)
    return fde


def analyze(row, window, objs, read):
    va, index, fv, lv, caller, table = row
    n = window["end"] - va
    code = read(".text", va, n)
    require(window["component"] == "action-dispatch" and sha(code) == window["target_body_sha256"], "target")
    hdr = read(".eh_frame_hdr", index, 8)
    require(hdr == struct.pack("<ii", va - 0xb9ea40, fv - 0xb9ea40), "index pair")
    obj = objs["outer"]
    stub, _ = compiled(objs["stub"], window, code)
    mid, _ = compiled(objs["checked"], window, code)
    final, sec = compiled(obj, window, code)
    records = dict(stub=stub, checked=mid, outer=final)
    native = read(".eh_frame", fv, 84)
    lsda = read(".gcc_except_table", lv, 40 if n == 4297 else 36)
    parsed = parse_lsda(lsda, 0, len(lsda), lambda *_: None)
    require(parsed["sites"] == final["sites"] and parsed["filters"] == {1: (-1,)}, "target LSDA")
    require(stub["lsda"] != final["lsda"] == mid["lsda"], "helper control")
    require(stub["fde"] == mid["fde"], "helper changed frame")
    tail = bytes.fromhex(mid["fde"])[16:]
    require(trimmed(tail) == bytes.fromhex(final["fde"])[16:] and
            len(tail) == (72 if n == 2664 else 68) and mid["last"] == (n == 2664) and not final["last"],
            "object order control")
    # At the observed layout only. The CIE back-distance is unsigned, the two PC32 fields signed.
    fde = place_fde(final, fv, va, lv)
    mutations = checked(fde, native) + checked(bytes.fromhex(final["lsda"]), lsda)
    reject(bytes.fromhex(stub["lsda"]), lsda)
    sibling = None
    if n == 2664:
        reject(place_fde(mid, fv, va, lv), native)
        sibling, = [other[3] for other in ROWS[:2] if other[3] != lv]
        exact(read(".gcc_except_table", sibling, 36), lsda)
        reject(place_fde(final, fv, va, sibling), native)
    else:
        exact(place_fde(mid, fv, va, lv), native)
    addr = {i.address: i for i in CS.disasm(code, va)}
    require(sum(i.size for i in addr.values()) == n, "decode extent")
    call = read(".text", caller, 5)
    require(call == b"\xe8" + struct.pack("<i", va - caller - 5), "caller")
    # Bind the cleanup interval and landing pads to decoded calls and compiler symbols.
    calls = []
    for off, (_, sym, _) in sorted(obj.relocations(sec).items()):
        symbol = obj.symbol(sym)
        for label, dest in (("clock", 0x5c842e0), ("elapsed", 0x5c84210), ("drop_in_place", 0x5620aa0),
                            ("_Unwind_Resume", 0x63f0a50), ("panic_in_cleanup", 0x64df4c0)):
            if label not in symbol:
                continue
            site = va + off - (2 if label == "panic_in_cleanup" else 1)
            ins = addr[site]
            require(ins.mnemonic == "call" and site + ins.size + struct.unpack("<i", ins.bytes[-4:])[0] == dest,
                    "call xref")
            calls.append([label, hex(site), ins.bytes.hex(), hex(dest)])
    require([x[0] for x in calls] == ["clock", "clock", "elapsed", "drop_in_place", "_Unwind_Resume",
                                      "panic_in_cleanup"], "timing and cleanup")
    _, clock, elapsed, drop, resume, panic = [int(x[1], 16) - va for x in calls]
    begin, size, pad, action = final["sites"][1]
    guard, span, fail, selector = final["sites"][-2]
    require(stub["sites"][1] == (begin, clock + 5 - begin, pad, 0) and begin + size == elapsed + 5
            and begin <= clock < elapsed and action == 0 and va + pad in addr and pad < guard <= drop
            and guard + span == drop + 5 <= resume < fail == panic and selector == 1, "cleanup intervals")
    # Recheck the 92 local branches to distinguish the copy-specific reader placements.
    rel = obj.relocations(sec)
    (field, (_, sym, add)), = [(k, r) for k, r in rel.items() if r[0] == 2 and
                               obj.section_name(obj.syms[r[1]][2]) == ".rodata." + final["symbol"]]
    tab = obj.syms[sym][2]
    require(obj.section(tab) == bytes(368) and len(obj.relocations(tab)) == 92 and
            va + field + struct.unpack_from("<i", code, field)[0] - add == table, "table reference")
    cells = bytearray()
    for p in range(0, 368, 4):
        owner, a = obj.place(obj.relocations(tab)[p])
        require(owner == sec and va + a - p in addr, "local arm")
        cells += struct.pack("<i", va + a - table - p)
    exact(cells, read(".rodata", table, 368))
    return dict(start=hex(va), end=hex(va+n), id=window["id"], target_sha256=sha(code), builds=records,
                hdr=[hex(index), hdr.hex()], fde=[hex(fv), native.hex()], lsda=[hex(lv), lsda.hex()],
                caller=[hex(caller), call.hex()], calls=calls, landing_pad=hex(va+pad),
                switch=[hex(table), sha(cells)], mutations_rejected=mutations,
                wrong_lsda_rejected=hex(sibling) if sibling else None)


def main():
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(node) == SHA, "node #115")
    secs = {s["name"]: s for s in sections(node)}

    def read(name, va, n):
        s = secs[name]
        i = va - s["address"]
        require(0 <= i <= s["size"] - n, name)
        return node[s["offset"] + i:s["offset"] + i + n]

    require(read(".eh_frame_hdr", 0xb9ea40, 4) == bytes.fromhex("011b033b"), "header format")
    rela = secs[".rela.dyn"]
    entries = struct.iter_unpack("<QQq", read(".rela.dyn", rela["address"], rela["size"]))
    refs = [r for r in entries if r[0] in (SLOT, 0x64df4c0)]
    require(sorted(refs) == [(0x64df4c0, 8, 0x1680cab), (SLOT, 8, 0x5cad7b0)], "RELATIVE slots")
    windows = json.loads((ROOT / "research/byte-windows/fp-action-dispatch.json").read_text())["windows"]
    WORK.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(WORK)
    os.environ["CARGO_BUILD_JOBS"] = "1"
    version = subprocess.check_output(RUST[:2] + ["-Vv"], text=True)
    require("release: 1.95.0" in version and "LLVM version: 22.1.2" in version, "rustc version")
    objs, builds = {}, {}
    with TemporaryDirectory(dir=WORK) as tmp:
        for phase in ("stub", "checked", "outer"):
            objs[phase], builds[phase] = build(Path(tmp) / phase, phase)
        _, again = build(Path(tmp) / "repeat", "outer")
        require(again == builds["outer"], "two clean builds")
    rows = []
    for row in ROWS:
        window, = [w for w in windows if w["start"] == row[0]]
        rows.append(analyze(row, window, objs, read))
    cie, = {b["cie"] for r in rows for b in r["builds"].values()}
    placed = bytearray.fromhex(cie)
    struct.pack_into("<i", placed, 19, SLOT - CIE - 19)
    mutations = checked(placed, read(".eh_frame", CIE, 32)) + sum(r["mutations_rejected"] for r in rows)
    require(mutations == 396, "unique compared bytes")
    pairs = [(cie, placed.hex())] + [(r["builds"]["outer"][k], r[k][1]) for r in rows for k in ("fde", "lsda")]
    raw = sum(x == y for a, b in pairs for x, y in zip(bytes.fromhex(a), bytes.fromhex(b), strict=True))
    result = dict(target_sha256=SHA, rustc=version.splitlines(), flags=RUST, inputs=builds, repeat=again["roots.o"],
                  relative=[[hex(a), k, hex(v)] for a, k, v in refs], cie=[hex(CIE), placed.hex()],
                  rows=rows, compared_bytes=mutations, raw_equal=raw, placed_equal=mutations, bit_flips_rejected=mutations)
    data = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if sys.argv[1:] == ["--dump"]:
        print(data, end="")
        return
    require(len(sys.argv) == 1 and data == (HERE / "records.json").read_text(), "records drift")
    print(HERE.name, SHA)
    for r in rows:
        print(r["start"], r["end"], "FDE", r["fde"][0], "LSDA", r["lsda"][0], "pad", r["landing_pad"])
    print(f"PASS {raw}/396 raw, 396/396 placed (3 FDEs, 112 exception bytes, 1 CIE), 2 identical final objects")
    print("Rejected 3 stub tables, 2 padded frames, 2 swapped pointers and 396 bit flips")


if __name__ == "__main__":
    main()
