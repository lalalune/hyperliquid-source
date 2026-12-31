"""RE-010 #3914: rebuild node #115 <MainAgent as Serialize>::serialize for
&mut rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>> (FDE 0x3be8dd0..0x3be8ff0) twice and
compare bytes. Never runs either ELF."""
import argparse
import json
import re
from pathlib import Path
import struct
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE.with_name("RE-010-node115-agent-serialize-borrowed-identity")))
from byte_progress import compare, digest, require
require = (lambda ok, message, _r=require: _r(bool(ok), message))  # noqa: E731; byte_progress.require takes an exact bool since bad2042874
from agent_serialize_links import named_call, replay
from borrowed_object import check_object, save_objects
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]
START, END = 0x3be8dd0, 0x3be8ff0
CALLS = [(0x3a, 0x3d4f9a0, "13write_map_len"), (0x64, 0x3d50540, "15write_array_len"),
         (0xc6, 0x419a5c0, "24serialize_newtype_struct"), (0x148, 0x41c6610, "9write_str"),
         (0x19c, 0x43bd910, "21do_reserve_and_handle"), (0x1c3, 0x43bd910, "21do_reserve_and_handle"),
         (0x1e8, 0x43bd910, "21do_reserve_and_handle"), (0x20f, 0x43bd910, "21do_reserve_and_handle")]
GOT = [(0x13d, 0x64e4d08, "10to_hex_raw")]
STRINGS = [(0xb3, 0x459f78, b"Time")]
NEWTYPE = 0x419a5c0
CALLERS = [0x4149ab8]
SYMBOL = "MainAgent"
SIZE_CONTROL = 16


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
    return dict((va, val) for va, kind, val in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")) if kind == 8)


def symbols(data, secs):
    names = table(data, secs, ".strtab")
    out = dict()
    for name, info, other, shndx, value, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab")):
        if info & 0xf == 2 and size:
            out[value] = (names[name:names.index(0, name)].decode(), size)
    return out


def dest(body, start, off):
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


def check(body, start, data, secs, syms=None):
    rel = relative(data, secs)
    calls = {}
    seen = dict()
    for off, va, part in CALLS:
        require(body[off - 1] == 0xe8, "call opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == va, "target call")
        else:
            calls[off] = named_call(syms, d, part)
        seen.setdefault(va, d)
        require(seen[va] == d, "one callee per target callee")
    got, refs = [], {}
    for off, slot, part in GOT:
        require(body[off - 2:off] == b"\xff\x15", "GOT call opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == slot and rel.get(d) == 0x2eabb50, "target GOT slot")
        else:
            section, = [s for s in secs if s["name"] == ".got"]
            require(section["address"] <= d <= section["address"] + section["size"] - 8, "probe GOT section")
            rows = [r for r in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")) if r[0] == d]
            require(d in rel and rows == [(d, 8, rel[d])] and rel[d] in syms, "probe GOT relocation")
            name, size = syms[rel[d]]
            require(re.fullmatch(r"_ZN17hl_l1s_maser_util10to_hex_raw17h[0-9a-f]{16}E", name)
                    and size == 503, "probe GOT target")
            refs[off] = dict(address=d, symbol=name, value=rel[d], size=size)
        got.append(hex(rel[d]))
    for off, va, text in STRINGS:
        require(body[off - 3:off - 1] == b"\x48\x8d", "lea opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == va, "target string address")
        else:
            section, = [s for s in secs if s["name"] == ".rodata"]
            require(section["address"] <= d <= section["address"] + section["size"] - len(text),
                    "probe literal section")
            refs[off] = dict(address=d, literal=text.decode())
        require(read(data, secs, d, len(text)) == text, "newtype name literal")
    return got if syms is None else dict(start=start, calls=calls, data=refs)


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fdes = eh_frame_records(data, secs)[1]
    fde, = [r for r in fdes if r["start"] == START]
    require(fde["end"] == END, "FDE changed")
    body = read(data, secs, START, END - START)
    require(START not in relative(data, secs).values(), "no address-taken slot")
    text, = [s for s in secs if s["name"] == ".text"]
    code = data[text["offset"]:text["offset"] + text["size"]]
    callers = [text["address"] + m.start() for m in re.finditer(re.escape(b"\xe8"), code)
               if m.start() + 5 <= len(code)
               and text["address"] + m.start() + 5 + struct.unpack_from("<i", code, m.start() + 1)[0] == START]
    require(callers == CALLERS, "direct callers %r" % callers)
    nt, = [r for r in fdes if r["start"] == NEWTYPE]
    require(b"_ExtStru" in read(data, secs, NEWTYPE, 0x40), "callee 0x419a5c0 compares the _ExtStruct name")
    return body, fde, check(body, START, data, secs), nt["end"] - nt["start"]


def rows_of():
    rows = [dict(offset=o, width=4, type=4, addend=-4, target_va=hex(v)) for o, v, _ in CALLS]
    rows += [dict(offset=o, width=4, type=41, addend=-4, target_va=hex(s)) for o, s, _ in GOT]
    rows += [dict(offset=o, width=4, type=2, addend=-4, target_va=hex(v)) for o, v, _ in STRINGS]
    rows.sort(key=lambda r: r["offset"])
    return rows


def call_symbols(obj, name, body, start, data, secs, syms):
    # Several names can share a linked address and size. Require the exact
    # original PLT32 referent at that address instead of relying on symbol order.
    object_sections = sections(obj)
    strings = table(obj, object_sections, ".strtab")
    symbols = list(struct.iter_unpack("<IBBHQQ", table(obj, object_sections, ".symtab")))
    linked_names = table(data, secs, ".strtab")
    linked = {(linked_names[i:linked_names.index(0, i)].decode(), va, size)
              for i, kind, _, _, va, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab"))
              if kind & 15 == 2}
    selected = syms.copy()
    for off, info, _ in struct.iter_unpack("<QQq", table(obj, object_sections, ".rela.text." + name)):
        if info & 0xffffffff != 4:
            continue
        va = dest(body, start, off)
        i = symbols[info >> 32][0]
        symbol = strings[i:strings.index(0, i)].decode()
        require(va in syms and (symbol, va, syms[va][1]) in linked, "linked PLT32 symbol")
        selected[va] = symbol, syms[va][1]
    return selected


def build(path, probe=HERE / "harness", exact=True):
    subprocess.run(CARGO + ["--manifest-path", str(probe / "Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release/hl_l1s_maser_bin").read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    found = [(v, x) for v, x in syms.items() if SYMBOL in x[0] and "9serialize" in x[0]]
    if not exact:
        sizes = []
        for va, (name, size) in found:
            body = read(data, secs, va, size)
            ext = any(b"_ExtStru" in read(data, secs, d, 0x40) for d in
                      [va + o + 5 + struct.unpack_from("<i", body, o + 1)[0] for o in range(size - 5) if body[o] == 0xe8]
                      if d in syms)
            sizes.append(dict(size=size, calls_outlined_newtype=ext))
        return sorted(sizes, key=lambda r: r["size"])
    hits = [(v, x) for v, x in found if x[1] == END - START]
    require(len(hits) == 1, "one 544-byte MainAgent::serialize instance, found %r" % [x[1] for _, x in found])
    (va, (name, size)), = hits
    body = read(data, secs, va, size)
    obj = save_objects(probe, path, data)[name]
    bound = call_symbols(obj, name, body, va, data, secs, syms)
    link = check(body, va, data, secs, bound)
    link["object"] = check_object(obj, name, body, link, data, rows_of(), path)
    frames = eh_frame_records(data, secs)[1]
    for address in {va, *(c["address"] for c in link["calls"].values()),
                    *(c["value"] for c in link["data"].values() if "value" in c)}:
        frame, = [r for r in frames if r["start"] == address]
        require(frame["end"] == address + bound[address][1], "linked probe FDE")
    return body, link, sorted(x[1] for _, x in found)


def control(captured, tmp):
    probe = HERE / ".control-cgu"
    shutil.rmtree(probe, ignore_errors=True)
    shutil.copytree(HERE / "harness", probe, ignore=shutil.ignore_patterns("target"))
    toml = (probe / "Cargo.toml").read_text()
    require("codegen-units = 2\n" in toml, "harness layout setting")
    (probe / "Cargo.toml").write_text(toml.replace("codegen-units = 2\n", "codegen-units = %d\n" % SIZE_CONTROL))
    try:
        sizes = build(Path(tmp) / "t-cgu", probe, exact=False)
    finally:
        shutil.rmtree(probe, ignore_errors=True)
    return dict(control="l1 codegen-units = %d" % SIZE_CONTROL, main_agent_serialize_instances=sizes,
                target_size=len(captured))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    captured, fde, tgot, nt_size = target()
    print(json.dumps(dict(direct_callers=[hex(c) for c in CALLERS], got_targets=tgot, newtype_callee_size=nt_size), sort_keys=True))
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, link, psizes = build(Path(tmp) / "first")
        second, second_link, second_sizes = build(Path(tmp) / "second")
        require(body == second and link == second_link and psizes == second_sizes, "build drift")
        print(json.dumps(dict(probe_main_agent_serialize_sizes=psizes), sort_keys=True))
        if args.controls:
            print(json.dumps(control(captured, tmp), sort_keys=True))
    rows = rows_of()
    result = compare(body, captured, rows)
    require(result["relocation_qualified"], "non-relocation difference")
    rejected = 0
    for off in [0, 0x30, 0xa5, 0x110, 0x188, 0x21f]:
        bad = bytearray(captured)
        bad[off] ^= 1
        require(not compare(body, bad, rows)["relocation_qualified"], "missed mutation")
        rejected += 1
    for k in range(len(rows)):
        if body[rows[k]["offset"]:rows[k]["offset"] + 4] == captured[rows[k]["offset"]:rows[k]["offset"] + 4]:
            continue
        require(not compare(body, captured, rows[:k] + rows[k + 1:])["relocation_qualified"], "missing mask")
        rejected += 1
    toml = (HERE / "harness/Cargo.toml").read_text()
    report = dict(target_sha256=SHA, fde=fde, cargo=CARGO,
                  profile=toml[toml.index("[profile.release]"):toml.index("[patch")].strip() + "\n" +
                  toml[toml.index("[profile.release.package"):].strip(),
                  builds=2, rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  relocations=rows, target_got_targets=tgot, direct_callers=[hex(c) for c in CALLERS],
                  target_body_sha256=digest(captured), source_body_sha256=digest(body), comparison=result,
                  rejected_mutations=rejected)
    if args.write:
        for name, value in [("records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()), ("body.bin", body)]:
            path = HERE / name
            path.write_bytes(value)
            require(path.read_bytes() == value, "drift in " + name)
    else:
        replay(HERE, report, body, [captured], [link])
    print(json.dumps([result["bytes"], result["equal_non_relocation_bytes"], result["non_relocation_bytes"]], sort_keys=True))


if __name__ == "__main__":
    main()
