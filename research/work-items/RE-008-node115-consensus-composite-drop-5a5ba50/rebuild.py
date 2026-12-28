"""Rebuild and compare the negative 0x5a5ba50 composite-drop probe.

From repository root:
  python3 -B research/work-items/RE-008-node115-consensus-composite-drop-5a5ba50/rebuild.py --build
  python3 -B research/work-items/RE-008-node115-consensus-composite-drop-5a5ba50/rebuild.py

All builds are offline and locked with an empty Cargo home. The 128-byte candidate
is five bytes longer than the target and is not eligible for registration. No
captured target or rebuilt candidate is executed.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x5A5BA50, 0x5A5BACB
OUT = ROOT / "work/re008-composite-drop-5a5ba50-final"
SYMBOL_PART = b"drop_in_place$LT$composite_drop_5a5ba50..Outer$GT$"
DIRECT = {0x5A3B0B0: "first", 0x5A3AAF0: "Links", 0x5A56E20: "Pair", 0x63F0A50: "_Unwind_Resume"}
GOTS = {0x64E6EB0, 0x64DF4C0}
EXPECTED_CONTROLS = {
    "codegen-units=8": 128,
    "codegen-units=16": 128,
    "feature no_unwind: remove the opaque first-drop panic edge": 103,
    "feature plain_sender: split Tx and channel-Arc cleanup": 175,
}
CONTROLS = [
    ("codegen-units=8", "cgu8", 8, ()),
    ("codegen-units=16", "cgu16", 16, ()),
    ("feature no_unwind: remove the opaque first-drop panic edge", "no-unwind", 2, ("no_unwind",)),
    ("feature plain_sender: split Tx and channel-Arc cleanup", "plain-sender", 2, ("plain_sender",)),
]
KINDS = {2: "PC32", 4: "PLT32", 9: "GOTPCREL", 41: "GOTPCRELX", 42: "REX_GOTPCRELX"}


def shdrs(data):
    shoff = struct.unpack_from("=Q", data, 40)[0]
    entsize, count, _ = struct.unpack_from("=HHH", data, 58)
    return [struct.unpack_from("=IIQQQQIIQQ", data, shoff + i * entsize) for i in range(count)]


def va_bytes(data, va, n):
    for _, typ, flags, addr, off, size, *_ in shdrs(data):
        if typ != 8 and flags & 2 and addr <= va and va + n <= addr + size:
            return data[off + va - addr:off + va - addr + n]
    raise ValueError("VA outside allocated sections")


def sym_name(data, rows, symtab, index, addend=0):
    st_name, st_info, _, shndx, _, _ = struct.unpack_from("=IBBHQQ", data, symtab[4] + 24 * index)
    strtab = rows[symtab[6]][4]
    if st_info & 0xF != 3:
        return data[strtab + st_name:data.index(b"\0", strtab + st_name)].decode()
    want = rows[shndx][3] + addend + 4
    for i in range(symtab[5] // 24):
        n, info, _, _, value, _ = struct.unpack_from("=IBBHQQ", data, symtab[4] + 24 * i)
        if info & 0xF == 2 and value == want:
            return data[strtab + n:data.index(b"\0", strtab + n)].decode()
    return "section+0x%x" % (addend + 4)


def function_and_relocations(data):
    rows = shdrs(data)
    syms = []
    for _, typ, _, _, off, size, link, _, _, _ in rows:
        if typ != 2:
            continue
        stroff = rows[link][4]
        for i in range(size // 24):
            st_name, st_info, _, _, value, sz = struct.unpack_from("=IBBHQQ", data, off + 24 * i)
            name = data[stroff + st_name:data.index(b"\0", stroff + st_name)]
            if SYMBOL_PART in name and st_info & 0xF == 2:
                syms.append((name.decode(), value, sz))
    if len(syms) != 1:
        raise ValueError("Expected one Outer drop symbol, found %r" % syms)
    sym, va, size = syms[0]
    relocs = []
    for _, typ, _, _, off, rsize, link, info, _, _ in rows:
        if typ == 4 and rows[info][3] <= va < rows[info][3] + rows[info][5]:
            for i in range(rsize // 24):
                r_off, r_info, addend = struct.unpack_from("=QQq", data, off + 24 * i)
                if va <= r_off < va + size:
                    relocs.append(dict(offset=r_off - va, width=4, type=r_info & 0xFFFFFFFF,
                                       addend=addend,
                                       symbol=sym_name(data, rows, rows[link], r_info >> 32, addend)))
    relocs.sort(key=lambda r: r["offset"])
    return sym, va, va_bytes(data, va, size), relocs


def target_data():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != TARGET_SHA256:
        raise ValueError("Target identity differs")
    return data


def got_relative(data, slot):
    found = []
    for _, typ, flags, _, off, size, _, _, _, _ in shdrs(data):
        if typ == 4 and flags & 2:
            for i in range(size // 24):
                offset, info, addend = struct.unpack_from("=QQq", data, off + 24 * i)
                if offset == slot:
                    found.append((info & 0xFFFFFFFF, addend))
    return found


def target_relocations(data):
    """Resolve only validated direct-call and RIP-call instructions in the complete FDE."""
    body = va_bytes(data, START, END - START)
    rows = []
    for i, byte in enumerate(body):
        if byte in (0xE8, 0xE9) and i + 5 <= len(body):
            dest = START + i + 5 + struct.unpack_from("<i", body, i + 1)[0]
            if dest in DIRECT:
                rows.append(dict(offset=i + 1, instruction_offset=i, direct_call=dest,
                                 destination_role=DIRECT[dest]))
        if body[i:i + 2] == b"\xff\x15" and i + 6 <= len(body):
            slot = START + i + 6 + struct.unpack_from("<i", body, i + 2)[0]
            if slot in GOTS:
                rows.append(dict(offset=i + 2, instruction_offset=i, got_slot=slot,
                                 slot_disk_value=struct.unpack("<Q", va_bytes(data, slot, 8))[0],
                                 dynamic_relocations=[dict(type=t, addend=a) for t, a in got_relative(data, slot)]))
    rows.sort(key=lambda r: r["offset"])
    assert [r["offset"] for r in rows] == [8, 28, 37, 56, 84, 93, 105, 113, 119], rows
    return rows


def direct_callers(data):
    for _, typ, flags, addr, off, size, *_ in shdrs(data):
        if typ == 1 and flags & 4 and addr <= START < addr + size:
            text = data[off:off + size]
            out = []
            for m in re.finditer(b"[\xE8\xE9]", text):
                i = m.start()
                if i + 5 <= size and addr + i + 5 + struct.unpack_from("<i", text, i + 1)[0] == START:
                    out.append(dict(pc=addr + i, opcode=text[i]))
            return out
    raise ValueError("No executable section contains target")


def fde_extent(data):
    import x4_drain_reachability_static as x4
    _, fdes, _ = x4.fde_extents(data)
    return [dict(start=f["start"], end=f["end"], lsda=f["lsda"], section=f["section"])
            for f in fdes if f["start"] <= START < f["end"]]


def caller_attribution(data):
    closure = json.loads((ROOT / "research/work-items/RE-008-node115-consensus-closure/records.json").read_text(encoding="utf-8"))
    locations = {}
    for fl in closure["files"]:
        for line in fl["locations"]:
            for fde in line["referencing_fdes"]:
                locations.setdefault(fde, set()).add(fl["path"].split("src/")[-1] + ":" + str(line["line"]))
    import x4_drain_reachability_static as x4
    _, fdes, _ = x4.fde_extents(data)
    rows = []
    for caller in direct_callers(data):
        containing = [f for f in fdes if f["start"] <= caller["pc"] < f["end"]]
        assert len(containing) == 1
        fde = containing[0]["start"]
        rows.append(dict(caller_pc=caller["pc"], caller_fde=fde,
                         source_locations=sorted(locations.get(fde, []))))
    return rows


def cargo(out, units, features=()):
    env = dict(os.environ,
               CARGO_HOME=str(OUT / "empty-cargo-home"),
               CARGO_TARGET_DIR=str(out),
               CARGO_NET_OFFLINE="true",
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units),
               RUSTFLAGS="-C link-arg=-Wl,--emit-relocs")
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
           "--manifest-path", str(HERE / "Cargo.toml")]
    if features:
        cmd += ["--features", ",".join(features)]
    subprocess.run(cmd, check=True, env=env)
    return (out / "release/composite-drop-5a5ba50").read_bytes()


def metrics(body, target):
    common = 0
    for a, b in zip(body, target):
        if a != b:
            break
        common += 1
    return dict(candidate_bytes=len(body), target_bytes=len(target),
                extent_match=len(body) == len(target),
                common_prefix_equal_bytes=common,
                shorter_prefix_bytes=min(len(body), len(target)),
                raw_equal_bytes_in_shorter_prefix=sum(a == b for a, b in zip(body, target)),
                relocation_qualified=False)


def control_row(binary, target):
    sym, _, body, _ = function_and_relocations(binary)
    return dict(source_symbol=sym, source_length=len(body),
                source_body_sha256=hashlib.sha256(body).hexdigest(),
                same_length=len(body) == len(target), comparison=metrics(body, target))


def build():
    data = target_data()
    target = va_bytes(data, START, END - START)
    built = cargo(OUT / "candidate", 2)
    controls = [(name, cargo(OUT / key, units, features)) for name, key, units, features in CONTROLS]
    sym, va, body, relocs = function_and_relocations(built)
    cmp = metrics(body, target)
    assert len(body) == 128 and not cmp["extent_match"]
    record = dict(
        name="composite drop layout and unwind probe; negative extent mismatch, no registration",
        start=START, end=END,
        target_body_sha256=hashlib.sha256(target).hexdigest(),
        source_symbol=sym, source_va=va, source_length=len(body),
        source_body_sha256=hashlib.sha256(body).hexdigest(),
        outer_size_bytes=128,
        relocations=[{k: r[k] for k in ("offset", "width", "type", "addend")} for r in relocs],
        source_relocation_symbols=[r["symbol"] for r in relocs],
        relocation_kinds=sorted(set(KINDS.get(r["type"], str(r["type"])) for r in relocs)),
        target_relocations=target_relocations(data),
        comparison=cmp,
        controls=[dict(control_row(binary, target), name=name) for name, binary in controls],
        direct_callers=direct_callers(data),
        caller_attribution=caller_attribution(data),
        fde=fde_extent(data),
    )
    assert {c["name"]: c["source_length"] for c in record["controls"]} == EXPECTED_CONTROLS
    (HERE / "rebuilt.hex").write_text(body.hex() + "\n", encoding="utf-8")
    (HERE / "target.objdump").write_text(subprocess.check_output([
        "objdump", "-d", "--start-address=0x5a5ba50", "--stop-address=0x5a5bacb", str(TARGET)], text=True), encoding="utf-8")
    (HERE / "candidate.objdump").write_text(subprocess.check_output([
        "objdump", "-d", "--disassemble=" + sym, str(OUT / "candidate/release/composite-drop-5a5ba50")], text=True), encoding="utf-8")
    version = subprocess.run(["rustc", "+1.95.0", "-V"], capture_output=True, text=True).stdout.strip()
    doc = dict(target_sha256=TARGET_SHA256, component="consensus",
               status="negative-extent-mismatch-no-registration", toolchain=version,
               build="cargo +1.95.0 build --release --offline --locked; empty CARGO_HOME; "
                     "repository path dependencies; tokio sync only; lto=thin; opt-level=3; "
                     "overflow-checks; candidate codegen-units=2; -Wl,--emit-relocs (link-time only)",
               record=record)
    (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(cmp, indent=2))


def check():
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    rec = doc["record"]
    data = target_data()
    target = va_bytes(data, START, END - START)
    body = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding="utf-8"))
    assert doc["target_sha256"] == TARGET_SHA256
    assert doc["status"] == "negative-extent-mismatch-no-registration"
    assert (rec["start"], rec["end"], rec["source_length"]) == (START, END, 128)
    assert rec["outer_size_bytes"] == 128
    assert hashlib.sha256(target).hexdigest() == rec["target_body_sha256"]
    assert hashlib.sha256(body).hexdigest() == rec["source_body_sha256"]
    cmp = metrics(body, target)
    assert cmp == rec["comparison"]
    assert not cmp["extent_match"] and not cmp["relocation_qualified"]
    assert target_relocations(data) == rec["target_relocations"]
    assert direct_callers(data) == rec["direct_callers"]
    assert caller_attribution(data) == rec["caller_attribution"]
    fde = fde_extent(data)
    assert fde == rec["fde"] and len(fde) == 1
    assert (fde[0]["start"], fde[0]["end"]) == (START, END)
    assert {c["name"]: c["source_length"] for c in rec["controls"]} == EXPECTED_CONTROLS
    for control in rec["controls"]:
        assert not control["same_length"] and not control["comparison"]["relocation_qualified"]
    assert len(rec["relocations"]) == 9
    symbols = rec["source_relocation_symbols"]
    assert "First$u20$as$u20$core..ops..drop..Drop" in symbols[0]
    assert sum("links_up..Links" in s for s in symbols) == 2
    assert sum("composite_drop_5a5ba50..Pair" in s for s in symbols) == 2
    assert sum("Arc$LT$T$C$A$GT$9drop_slow" in s for s in symbols) == 2
    assert symbols[-2] == "_Unwind_Resume" and "panic_in_cleanup" in symbols[-1]
    bad = bytearray(body)
    bad[0] ^= 1
    bad_cmp = metrics(bytes(bad), target)
    assert bad_cmp["common_prefix_equal_bytes"] == 0
    assert bad_cmp["raw_equal_bytes_in_shorter_prefix"] == cmp["raw_equal_bytes_in_shorter_prefix"] - 1
    print(json.dumps(dict(status=doc["status"], **cmp), indent=2))
    return cmp


if __name__ == "__main__":
    if "--build" in sys.argv[1:]:
        build()
    else:
        check()
