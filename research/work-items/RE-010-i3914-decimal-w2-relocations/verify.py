"""Static, unregistered #3914 comparison. Read the ELF object before interpreting linked calls."""
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / "RE-010-node115-decimal-w2-partial"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WRAPPER = "_ZN24l1_shared_decimal_w2_lib17decimal_scaler_w2"
CALLS = [(23, 9, -4), (71, 4, -4), (180, 4, -4)]


def build(directory, eager):
    src = directory / "probe"
    shutil.copytree(PRIOR / "probe", src)
    if eager:
        manifest = src / "Cargo.toml"
        manifest.write_text(manifest.read_text().replace("opt-level = 2", "opt-level = 3"))
        shutil.copyfile(HERE / "wrapper.rs", src / "wrapper/src/lib.rs")
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory / "out"), CARGO_NET_OFFLINE="true")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline"],
                   cwd=src, env=env, check=True)
    release = directory / "out/release"
    exe = (release / "l1_shared_decimal_w2_partial").read_bytes()
    lib, = (release / "deps").glob("libl1_shared_decimal_w2_lib-*.rlib")
    members = subprocess.check_output(["ar", "t", lib], text=True).splitlines()
    objects = [subprocess.check_output(["ar", "p", lib, m]) for m in members if m.endswith(".o")]
    obj, = [o for o in objects if (".rela.text." + WRAPPER).encode() in o]
    return exe, obj


def part(data, name):
    s, = [s for s in sections(data) if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def symbols(data):
    strings = part(data, ".strtab")
    return [(strings[p:strings.index(b"\0", p)].decode(), info & 15, index, va, size)
            for p, info, _, index, va, size in struct.iter_unpack("<IBBHQQ", part(data, ".symtab"))]


def object_fields(obj):
    require(struct.unpack_from("<HH", obj, 16) == (1, 62), "expected x86-64 ET_REL")
    table = symbols(obj)
    (name, _, index, va, size), = [s for s in table if s[0].startswith(WRAPPER) and s[1] == 2]
    text = sections(obj)[index]["name"]
    raw = part(obj, text)
    require(text == ".text." + name and va == 0 and size == len(raw) == 297, "wrapper section")
    rela = part(obj, ".rela" + text)
    entries = list(struct.iter_unpack("<QQq", rela))
    fields = [(off, info & 0xffffffff, add) for off, info, add in entries]
    require(fields == CALLS, f"RELA fields {fields}")
    scaler, drop1, drop2 = [table[info >> 32] for _, info, _ in entries]
    require(scaler[0].startswith("_ZN24l1_shared_decimal_w2_dep10scale_core") and
            scaler[2] == 0 and drop1 == drop2 and drop1[1] == 3, "RELA symbols")
    # The two PLT32 entries name a section. Resolve the local function in that section.
    drop, = [s[0] for s in table if s[1] == 2 and s[2] == drop1[2] and s[3] == 0]
    require("drop_in_place" in drop and "w2_dep..Err112" in drop, "wrong drop type")
    masks = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
    return name, raw, masks, scaler[0], drop


def image(data):
    secs = sections(data)
    rows = eh_frame_records(data, secs)[1]
    text, = [s for s in secs if s["name"] == ".text"]

    def body(va, size):
        row, = [r for r in rows if r["start"] == va]
        start = va - text["address"]
        require(row["end"] == va + size and 0 <= start <= text["size"] - size, "FDE extent")
        offset = text["offset"] + start
        code = data[offset:offset + size]
        print("FDE", hex(row["fde"]), hex(va), hex(va + size), size, digest(code))
        return code

    return body


def destinations(code, va):
    require(code[21:23] == b"\xff\x15" and code[70] == code[179] == 0xe8, "call opcodes")
    return [va + off + 4 + struct.unpack_from("<i", code, off)[0] for off, _, _ in CALLS]


def check_path(data, code, va, slot, scaler, drop):
    targets = destinations(code, va)
    require(targets == [slot, drop, drop], "call targets")
    got, = [s for s in sections(data) if s["name"] == ".got"]
    require(got["address"] <= slot <= got["address"] + got["size"] - 8, "slot outside GOT")
    row, = [r for r in struct.iter_unpack("<QQq", part(data, ".rela.dyn")) if r[0] == slot]
    require(row == (slot, 8, scaler), "RELATIVE scaler slot")
    # The nonzero path writes the value, then success tag, before its first drop.
    require(code[56:65] == bytes.fromhex("48 89 43 08 66 c7 03 a2 01"), "success stores")
    # The scaler error path writes tag 173 BEFORE the final +8 store.
    require(code[259:268] == bytes.fromhex("66 c7 03 ad 00 48 89 43 08"), "error stores")
    require(code[280:285] == bytes.fromhex("66 c7 03 ad 00"), "zero case")
    print("calls", hex(va), [hex(t) for t in targets], "scaler", hex(scaler),
          "error tag", hex(va + 259), "then qword +8", hex(va + 264))
    for off, _, _ in CALLS:
        for j in range(off, off + 4):
            changed = bytearray(code)
            changed[j] ^= 1
            require(destinations(changed, va) != targets, "unchanged mutated displacement")


def measure(src, dst, fields, raw):
    result = compare(src, dst, fields)
    print("raw", result["raw_equal_bytes"], "differences", result["raw_difference_offsets"],
          "outside fields", result["equal_non_relocation_bytes"], "/", result["non_relocation_bytes"])
    require(result["raw_equal_bytes"] == raw and result["non_relocation_bytes"] == 285
            and result["relocation_qualified"], "comparison")
    masked = {j for f in fields for j in range(f["offset"], f["offset"] + f["width"])}
    for i in set(range(len(dst))) - masked:
        bad = bytearray(dst)
        bad[i] ^= 1
        require(not compare(src, bad, fields)["relocation_qualified"], "mutation")
    for i in range(len(fields)):
        require(not compare(src, dst, fields[:i] + fields[i + 1:])["relocation_qualified"], "ablation")


def replay(tmp):
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == NODE, "target hash")
    print("node115", NODE)
    print("source", digest((HERE / "wrapper.rs").read_bytes()))
    # Rebuild the original partial without modifying its files or dependency graph.
    manifest = (PRIOR / "MANIFEST.sha256").read_bytes()
    require(digest(manifest) == "ffa249aa1b1ea2e51af4a8673b7fef334df4f54ec9f26f928bea3dcfbf434d26",
            "prior manifest")
    for line in manifest.decode().splitlines():
        want, file = line.split()
        require(digest((PRIOR / file).read_bytes()) == want, file)
    original, _ = build(tmp / "partial", False)
    old, = [s for s in symbols(original) if s[0].startswith(WRAPPER)]
    require(old[4] == 293 and image(original)(old[3], 293) == (PRIOR / "body.bin").read_bytes(),
            "prior negative")
    print("prior 293 != 297, extent mismatch")

    exe, obj = build(tmp / "first", True)
    again, obj2 = build(tmp / "second", True)
    require(exe == again and obj == obj2, "fresh builds differ")
    print("two fresh builds: matching executable", digest(exe))
    name, unlinked, fields, scaler, drop = object_fields(obj)
    print("ET_REL", digest(obj), name, "section", digest(unlinked))
    print("fields", fields, "symbols", scaler, drop, drop)
    # Mutate the ELF relocation type itself, leaving all instruction bytes intact.
    start, = [s["offset"] for s in sections(obj) if s["name"] == ".rela.text." + name]
    changed = bytearray(obj)
    struct.pack_into("<I", changed, start + 8, 41)
    try:
        object_fields(changed)
    except ValueError as exc:
        require(str(exc).startswith("RELA fields"), "unrelated rejection")
        print("rejected kind 41", exc)
    else:
        raise ValueError("wrong GOT relocation accepted")

    syms = {n: (addr, size) for n, kind, _, addr, size in symbols(exe) if kind == 2}
    va, length = syms[name]
    compiled, native = image(exe), image(node)
    linked = compiled(va, length)
    require(digest(linked) == "e3cace744163f7c35b573e20294b7859b00e9fea99de1783f64da7052bd1a835",
            "linked wrapper")
    linked_cmp = compare(unlinked, linked, fields)
    require(linked_cmp["relocation_qualified"], "unlinked schedule")
    print("ET_REL to linked wrapper differences", linked_cmp["raw_difference_offsets"])
    check_path(exe, linked, va, destinations(linked, va)[0], syms[scaler][0], syms[drop][0])
    require(syms[drop][1] == 601, "probe drop extent")
    compiled(*syms[drop])
    a, b = native(0x274b760, 297), native(0x57c70c0, 297)
    check_path(node, a, 0x274b760, 0x64e6468, 0x421e9d0, 0x277e390)
    check_path(node, b, 0x57c70c0, 0x64e6468, 0x421e9d0, 0x57e1600)
    native(0x421e9d0, 740)
    native(0x277e390, 755)
    native(0x57e1600, 842)
    measure(linked, a, fields, 289)
    measure(linked, b, fields, 288)
    measure(a, b, fields, 287)
    print("rejected 855 outside-field mutations, 9 field removals, 36 displacement mutations")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        replay(Path(tmp))
