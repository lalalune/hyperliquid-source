"""Rebuild and compare the negative 0x5a57c90 layout probe; never execute the target.

From repository root:
  python3 -B research/work-items/RE-008-node115-consensus-async-drop-5a57c90/rebuild.py --build
  python3 -B research/work-items/RE-008-node115-consensus-async-drop-5a57c90/rebuild.py

--build uses an empty Cargo home under ignored work/, repository path dependencies,
and four offline locked builds. This negative candidate adds no registration. The
pre-existing node115-xcopy-5a57c90 transport exact-copy row is separate evidence.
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
import byte_progress  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x5A57C90, 0x5A57D09
OUT = ROOT / "work/re008-consensus-async-drop-5a57c90"
SYMBOL_PART = (b"drop_in_place$LT$node115_consensus_async_drop_5a57c90..outer..$u7b$$u7b$closure$u7d$$u7d$$GT$",)
UNWIND_RESUME = 0x63F0A50
DIRECT = {
    0x5A47120: "first",
    0x5A462F0: "second",
}
EXPECTED_DIFFS = [10, 56, 111]
EXPECTED_SIZES = {"outer": 568, "first": 480, "second": 432}
KINDS = {2: "PC32", 4: "PLT32", 9: "GOTPCREL", 41: "GOTPCRELX", 42: "REX_GOTPCRELX"}
CONTROLS = [
    ("simple Vec without the 56-byte repr(C) local", "simple_vec", ("simple_vec",)),
    ("byte-aligned 72-byte capture", "u8_capture", ("u8_capture",)),
    ("async fn argument instead of one async-move capture", "async_fn", ("async_fn",)),
]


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
            if any(q in name for q in SYMBOL_PART) and b".llvm." not in name and st_info & 0xF == 2:
                syms.append((name.decode(), value, sz))
    if not syms or len(set(z for _, _, z in syms)) != 1:
        raise ValueError("Expected rebuilt function copies of one size, found %r" % syms)
    sym, va, size = min(syms, key=lambda r: r[1])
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


def target_destinations(data, relocs):
    rows = []
    for r in relocs:
        pc = START + r["offset"]
        disp = struct.unpack("<i", va_bytes(data, pc, 4))[0]
        dest = pc + 4 + disp
        if va_bytes(data, pc - 1, 1) in (b"\xE8", b"\xE9"):
            rows.append(dict(offset=r["offset"], direct_call=dest))
            continue
        dyn = got_relative(data, dest)
        rows.append(dict(offset=r["offset"], got_slot=dest,
                         slot_disk_value=struct.unpack("<Q", va_bytes(data, dest, 8))[0],
                         dynamic_relocations=[dict(type=t, addend=a) for t, a in dyn]))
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
    closure = json.loads((ROOT / "research/work-items/RE-008-node115-consensus-closure/records.json").read_text())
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


def cargo(out, features=()):
    env = dict(os.environ,
               CARGO_HOME=str(OUT / "empty-cargo-home"),
               CARGO_TARGET_DIR=str(out),
               CARGO_NET_OFFLINE="true",
               RUSTFLAGS="-C link-arg=-Wl,--emit-relocs")
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
           "--manifest-path", str(HERE / "Cargo.toml")]
    if features:
        cmd += ["--features", ",".join(features)]
    subprocess.run(cmd, check=True, env=env)
    return (out / "release" / "node115-consensus-async-drop-5a57c90").read_bytes()


def make_layout():
    out = OUT / "layout"
    env = dict(os.environ,
               CARGO_HOME=str(OUT / "empty-cargo-home"),
               CARGO_TARGET_DIR=str(out),
               CARGO_NET_OFFLINE="true",
               RUSTFLAGS="-C link-arg=-Wl,--emit-relocs",
               RUSTC_BOOTSTRAP="1")
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
           "--manifest-path", str(HERE / "Cargo.toml"), "--", "-Zprint-type-sizes"]
    # Cargo otherwise reuses the prior rustc invocation and emits no fresh type-size report.
    os.utime(HERE / "src/main.rs", None)
    result = subprocess.run(cmd, check=True, env=env, text=True, capture_output=True)
    log = result.stdout + result.stderr
    (OUT / "layout-full.log").write_text(log)
    blocks = re.split(r"(?=print-type-size type:)", log)
    selected = []
    for block in blocks:
        if ("{async block@src/main.rs" in block or
                "type: `{async fn body of first()}`" in block or
                "type: `{async fn body of second()}`" in block):
            selected.append(block.strip())
    text = "\n\n".join(selected) + "\n"
    (HERE / "layout.txt").write_text(text)
    sizes = {}
    for name, pattern in (
        ("outer", r"print-type-size type: `\{async block@src/main\.rs:[^}]+\}`: (\d+) bytes"),
        ("first", r"print-type-size type: `\{async fn body of first\(\)\}`: (\d+) bytes"),
        ("second", r"print-type-size type: `\{async fn body of second\(\)\}`: (\d+) bytes"),
    ):
        match = re.search(pattern, log)
        assert match, name
        sizes[name] = int(match.group(1))
    assert sizes == EXPECTED_SIZES, sizes
    return sizes


def comparison(body, target, relocs):
    return byte_progress.compare(body, target, relocs)


def control_row(binary, target):
    try:
        sym, _, body, relocs = function_and_relocations(binary)
    except ValueError as exc:
        return dict(present=False, note=str(exc)[:200])
    row = dict(present=True, source_symbol=sym, source_length=len(body),
               same_length=len(body) == len(target),
               source_body_sha256=hashlib.sha256(body).hexdigest())
    if len(body) == len(target):
        row["comparison"] = comparison(body, target, relocs)
    return row


def build():
    data = target_data()
    target = va_bytes(data, START, END - START)
    built = cargo(OUT / "candidate")
    controls = [(name, key, cargo(OUT / key, features)) for name, key, features in CONTROLS]
    sym, va, body, relocs = function_and_relocations(built)
    cmp = comparison(body, target, relocs)
    sizes = make_layout()
    record = dict(
        name="async-move drop layout probe; negative candidate, no registration",
        start=START, end=END,
        target_body_sha256=hashlib.sha256(target).hexdigest(),
        source_symbol=sym, source_va=va, source_length=len(body),
        source_body_sha256=hashlib.sha256(body).hexdigest(),
        source_type_sizes=sizes,
        relocations=[{k: r[k] for k in ("offset", "width", "type", "addend")} for r in relocs],
        source_relocation_symbols=[r["symbol"] for r in relocs],
        relocation_kinds=sorted(set(KINDS.get(r["type"], str(r["type"])) for r in relocs)),
        target_relocation_destinations=target_destinations(data, relocs),
        comparison=cmp,
        controls=[dict(control_row(binary, target), name=name) for name, _, binary in controls],
        direct_callers=direct_callers(data),
        caller_attribution=caller_attribution(data),
        fde=fde_extent(data),
    )
    assert cmp["non_relocation_difference_offsets"] == EXPECTED_DIFFS, cmp
    assert not cmp["relocation_qualified"]
    (HERE / "rebuilt.hex").write_text(body.hex() + "\n")
    (HERE / "target.objdump").write_text(subprocess.check_output([
        "objdump", "-d", "--start-address=0x5a57c90", "--stop-address=0x5a57d09",
        str(TARGET)], text=True))
    version = subprocess.run(["rustc", "+1.95.0", "-V"], capture_output=True, text=True).stdout.strip()
    doc = dict(target_sha256=TARGET_SHA256, component="consensus",
               status="negative-no-registration", toolchain=version,
               build="cargo +1.95.0 build --release --offline --locked; empty CARGO_HOME; "
                     "repository path dependencies; lto=thin; opt-level=3; overflow-checks; "
                     "codegen-units=16; -Wl,--emit-relocs (link-time only)",
               record=record)
    (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    print(json.dumps(cmp, indent=2))


def check():
    doc = json.loads((HERE / "records.json").read_text())
    rec = doc["record"]
    data = target_data()
    target = va_bytes(data, START, END - START)
    body = bytes.fromhex((HERE / "rebuilt.hex").read_text())
    assert doc["target_sha256"] == TARGET_SHA256
    assert doc["status"] == "negative-no-registration"
    assert (rec["start"], rec["end"], rec["source_length"]) == (START, END, END - START)
    assert rec["source_type_sizes"] == EXPECTED_SIZES
    assert hashlib.sha256(target).hexdigest() == rec["target_body_sha256"]
    assert hashlib.sha256(body).hexdigest() == rec["source_body_sha256"]
    cmp = comparison(body, target, rec["relocations"])
    assert cmp == rec["comparison"]
    assert cmp["non_relocation_difference_offsets"] == EXPECTED_DIFFS
    assert not cmp["relocation_qualified"]
    destinations = target_destinations(data, rec["relocations"])
    assert destinations == rec["target_relocation_destinations"]
    for dest, symbol in zip(destinations, rec["source_relocation_symbols"]):
        if "direct_call" in dest:
            ok = ((dest["direct_call"], symbol) == (UNWIND_RESUME, "_Unwind_Resume") or
                  (dest["direct_call"] in DIRECT and DIRECT[dest["direct_call"]] in symbol))
            assert ok, (dest, symbol)
        else:
            assert dest["slot_disk_value"] == 0 and len(dest["dynamic_relocations"]) == 1, dest
            assert dest["dynamic_relocations"][0]["type"] == 8, dest
    assert direct_callers(data) == rec["direct_callers"]
    assert caller_attribution(data) == rec["caller_attribution"]
    fde = fde_extent(data)
    assert fde == rec["fde"] and len(fde) == 1
    assert (fde[0]["start"], fde[0]["end"]) == (START, END)
    masked = {o for r in rec["relocations"] for o in range(r["offset"], r["offset"] + 4)}
    matching = next(i for i in range(len(body)) if i not in masked and body[i] == target[i])
    bad = bytearray(body)
    bad[matching] ^= 1
    bad_cmp = comparison(bytes(bad), target, rec["relocations"])
    assert len(bad_cmp["non_relocation_difference_offsets"]) == len(EXPECTED_DIFFS) + 1
    try:
        comparison(body[:-1], target, rec["relocations"])
    except ValueError:
        pass
    else:
        raise AssertionError("Truncated body accepted")
    print(json.dumps({"status": doc["status"], "bytes": cmp["bytes"],
                      "raw_equal_bytes": cmp["raw_equal_bytes"],
                      "non_relocation_equal": "%d/%d" % (
                          cmp["equal_non_relocation_bytes"], cmp["non_relocation_bytes"]),
                      "non_relocation_difference_offsets": EXPECTED_DIFFS}, indent=2))
    return cmp


if __name__ == "__main__":
    if "--build" in sys.argv[1:]:
        build()
    else:
        check()
