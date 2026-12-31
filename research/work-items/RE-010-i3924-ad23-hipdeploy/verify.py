#!/usr/bin/env python3
"""RE-010 #3924. Verify central node #115 HIP-3 deploy, jump tables, calls and unwind records."""
import argparse
from functools import lru_cache
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE), str(ROOT / "tools")]
import byte_progress as bp
import unwind_compare_115 as unwind
from vectors import (SLOTS, START, END, TABLE, DIRECT, FALLBACK_GOT, FALLBACK, MEMCPY, ITERATORS,
                     differential, validate_projection)
import x86_115

check = unwind.require
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "7f21f18d2f99514a8d8d5c84635931ecb883bada"
HARNESS = ROOT / "src/node115-risk-spot-keyed-refresh"
LOCK = "ce244d819a20d67fd5d4a02ec93391ee8b46885c266eaf33bb54a42dbdd894c3"
SOURCES = ("deploy.rs", "fixtures.rs", "vectors.py", "verify.py")
CARGO = ["cargo", "+1.95.0", "build", "--quiet", "--locked", "--offline", "--release", "-j1", "-p", "tikv-jemallocator"]
RUST = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021", "-O", "-Coverflow-checks=yes"]
SHARD = ROOT / "research/byte-windows/action-dispatch-ad23-hipdeploy.json"
PLT = 0x63f0a50
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def encode(value):
    return (json.dumps(value, default=bytes.hex, indent=2, sort_keys=True) + "\n").encode()


def plain(value):
    return json.loads(encode(value))


def read_target():
    manifest = json.loads((ROOT / "provenance/artifacts.json").read_bytes())
    item, = [i for i in manifest["files"] if i["path"] == unwind.TARGET]
    check(item["sha256"] == SHA == unwind.SHA256 == x86_115.SHA256, "wrong release")
    image = unwind.load_target()  # Checks SHA before parsing the ELF.
    check(len(image.data) == item["size"] and sha(image.data) == SHA, "wrong artifact")
    return image


def section(image, name, va, n):
    s = image.secs[name]
    offset = va - s["address"]
    check(0 <= offset < offset+n <= s["size"], f"outside {name}")
    return image.data[s["offset"]+offset:s["offset"]+offset+n]


def xrefs(image):
    rows = []
    for start, va in ((0x2bdbaa0, 0x2bdca84), (0x2c1c680, 0x2c1c9e1)):
        length = image.frame(start)["range"]
        caller = image.body(start, length)
        check(start <= va < va+5 <= start+length, "caller extent")
        code = caller[va-start:va-start+5]
        check(code[0] == 0xe8 and va+5+struct.unpack_from("<i", code, 1)[0] == START,
              "caller target")
        check(va in {i.address for i in MD.disasm(caller, start)}, "caller instruction boundary")
        rows.append(dict(start=start, end=start+length, sha256=sha(caller), call=va, instruction=code.hex()))
    return rows


def fields(elf, section_name):
    rel = elf.get_section_by_name(".rela"+section_name)
    if rel is None:
        return []
    check(elf.get_section(rel["sh_info"]).name == section_name, "relocation owner")
    syms = elf.get_section(rel["sh_link"])
    rows = []
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        check(sym["st_value"] == 0, "nonzero symbol offset")
        k = r["r_info_type"]
        rows.append(dict(offset=r["r_offset"], width=8 if k == 1 else 4, kind=k,
                         addend=r["r_addend"], symbol=name))
    return rows


def require_equal(expected, got):
    check(expected == got, "byte corruption or wrong extent")


def reject_mutations(checker, original):
    for i in range(len(original)+2):
        if i < len(original):
            bad = bytearray(original)
            bad[i] ^= 1
        elif i == len(original):
            bad = original[:-1]
        else:
            bad = original+b"\x00"
        try:
            checker(bytes(bad))
        except ValueError:
            continue
        raise ValueError(f"accepted changed byte or extent {i}")
    return len(original)+2


def must_fail(fn):
    try:
        fn()
    except ValueError:
        return
    raise ValueError("accepted a redirected edge or changed relocation")



def anchors(image):
    # All RIP-relative operands land on real ELF relocations, including the memcpy import.
    slots = {}
    expected = {**SLOTS, FALLBACK_GOT: FALLBACK}
    elf = ELFFile(io.BytesIO(image.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    sym = elf.get_section(dyn["sh_link"])
    section_info = image.secs[".rela.dyn"]
    raw = image.data[section_info["offset"]:section_info["offset"] + section_info["size"]]
    for address, info, addend in struct.iter_unpack("<QQq", raw):
        if address in expected:
            check(address not in slots and info == 8 and addend == expected[address], "wrong GOT slot")
            slots[address] = addend
        elif address == MEMCPY:
            check(address not in slots and info & 0xffffffff == 6 and addend == 0
                  and sym.get_symbol(info >> 32).name == "memcpy", "wrong memcpy import")
            slots[address] = "memcpy"
    check(slots == {**expected, MEMCPY: "memcpy"}, "absent GOT fields")
    stub = section(image, ".plt", PLT, 16)
    check(stub[:2] == b"\xff\x25", "PLT stub")
    slot = PLT + 6 + struct.unpack_from("<i", stub, 2)[0]
    rel = elf.get_section_by_name(".rela.plt")
    row, = [r for r in rel.iter_relocations() if r["r_offset"] == slot]
    name = elf.get_section(rel["sh_link"]).get_symbol(row["r_info_sym"]).name
    check((slot, row["r_info_type"], row["r_addend"], name) ==
          (0x64ee178, 7, 0, "_Unwind_Resume"), "PLT resolution")
    callees = {}
    for target in sorted(set(DIRECT) | set(SLOTS.values()) | set(ITERATORS)):
        extent = image.frame(target)["range"]
        body = image.body(target, extent)
        callees[hex(target)] = dict(length=extent, sha256=sha(body))
    check(image.frame(0x141e264)["range"] == 21, "allocation-error FDE")
    return dict(slots={hex(k): v for k, v in sorted(slots.items())}, plt=dict(
        start=PLT, stub=stub.hex(), slot=slot, symbol=name), callees=callees)


def compile_probe(folder, deps, counter=False):
    folder.mkdir()
    shutil.copyfile(HERE/"deploy.rs", folder/"deploy.rs")
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    cmd = [*RUST, "--emit=obj", "--crate-name=hip", "--crate-type=bin", "-Clto=thin",
           "-Ccodegen-units=16", "-Csymbol-mangling-version=v0", "-Ldependency="+str(deps),
           "--extern", "tikv_jemallocator="+str(lib)]
    if counter:
        cmd += ["--cfg", "counter"]
    cmd += ["deploy.rs"]
    subprocess.run(cmd, cwd=folder, check=True)
    found, helpers = [], {}
    for file in sorted(folder.glob("hip.hip.*.rcgu.o")):
        blob = file.read_bytes()
        obj = unwind.Object(blob)
        elf = ELFFile(io.BytesIO(blob))
        for names, sc, off, length in obj.functions():
            sec = elf.get_section(sc)
            if "deploy" in names:
                check(sec.name == ".text.deploy" and off == 0 and length == sec.data_size,
                      "complete deploy STT_FUNC")
                table = elf.get_section_by_name(".rodata.deploy")
                found.append(dict(body=sec.data().hex(), relocations=fields(elf, sec.name),
                                  compiled_frame=plain(obj.frame(sc, off)), table=table.data().hex(),
                                  table_relocations=fields(elf, table.name),
                                  command=[v.replace(str(lib), "$ALLOC").replace(str(deps), "$DEPS") for v in cmd]))
            else:
                for key in [sec.name, *names]:
                    helpers[key] = (blob, sc, off, length)
    record, = found
    if not counter:
        # Retain the actual object projections for every direct non-PLT callee.
        extracted = {}
        for r in record["relocations"]:
            name = r["symbol"]
            if r["kind"] != 4 or name == "_Unwind_Resume" or name in extracted:
                continue
            blob, sc, offset, length = helpers[name]
            elf = ELFFile(io.BytesIO(blob))
            sec = elf.get_section(sc)
            check(offset == 0 and length == sec.data_size, "complete helper symbol")
            extracted[name] = dict(body=sec.data().hex(), relocations=fields(elf, sec.name),
                                   compiled_frame=plain(unwind.Object(blob).frame(sc, offset)))
        record["helpers"] = extracted
    return record


def bindings():
    # Order and signatures from the field-specific branches of the gate and clone.
    # Every tuple gives a monomorphization fragment, relocation type and symbol VA.
    malloc = (("_rjem_malloc",), 9, 0x64df480)
    memcpy = (("memcpy",), 9, MEMCPY)
    pair = [malloc, memcpy]
    tree = [(("8BTreeMap", typ, "5Clone5clone"), 4, addr) for typ, addr in (
        ("10MarginMode", 0x246cae0), ("6StringB17_", 0x246cb30), ("6StringyE", 0x246c950),
        ("3Fee", 0x246ca90), ("6StringmE", 0x246cbd0))]
    ring = [(("8VecDeque", typ, "5Clone5clone"), 4, addr) for typ, addr in (
        ("10MarginMode", 0x24eb5e0), ("6StringB13_", 0x24f1e20), ("6StringyEE", 0x24edf30),
        ("3Fee", 0x24f65b0), ("6StringmEE", 0x24f5750))]
    vec = [(("3Vec", typ, "5Clone5clone"), 4, addr) for typ, addr in (
        ("6Record", 0x2321f50), ("3VecNtNtB7_6string6StringE", 0x2323810),
        ("3VecmE", 0x2323690), ("6Cancel", 0x2322c30), ("5Order", 0x23224f0), ("10SubBuilder", 0x2322930))]
    table = ((".rodata.deploy",), 2, TABLE)
    string = (("6string", "6String", "5Clone5clone"), 9, 0x64df710)
    fail = (("7raw_vec12handle_error",), 9, 0x64df498)
    dealloc = (("_rjem_sdallocx",), 9, 0x64df4a0)
    drop_reg = (("13drop_in_place", "8Register"), 4, 0x2932e00)
    resume = (("_Unwind_Resume",), 4, PLT)
    return [
        (("3hip7account",), 4, 0x2a8a770), table, *(pair * 8), malloc, *(pair * 2), malloc,
        tree[0], tree[1], *(pair * 5), tree[2], *(pair * 5), tree[3], tree[4], tree[1], tree[1],
        *ring, ring[1], ring[1], tree[1], ring[1], vec[0], tree[1], ring[1], tree[1], table,
        (("3hip8dispatch",), 4, 0x2c47660), string, vec[1], string, string, ring[1], *vec[2:], string,
        *([fail] * 10), (("raw_error",), 9, 0x64df498), fail, fail,
        dealloc, dealloc, drop_reg, resume, drop_reg, resume, dealloc,
        (("13drop_in_place", "6Record", "3Vec", "3Map"), 4, 0x2931bf0), dealloc, dealloc, dealloc,
        (("13drop_in_place", "6Record", "3Map"), 4, 0x2930eb0), dealloc, resume,
        (("16panic_in_cleanup",), 9, 0x64df4c0)
    ]


@lru_cache(maxsize=4)
def instructions(raw):
    rows = list(MD.disasm(raw, 0))
    check(len(rows) > 0 and rows[-1].address+rows[-1].size == len(raw), "incomplete disassembly")
    return {i.address+i.size-4: i for i in rows}


def place(raw, rel, counter=False):
    check(len(raw) == END-START and len(rel) == len(bindings()) == 104, "source extent/relocations")
    placed, inst = bytearray(raw), instructions(raw)
    syms, dests, rows, previous = {}, {}, [], -4
    for i, (r, (tokens, kind, address)) in enumerate(zip(rel, bindings(), strict=True)):
        offset, symbol = r["offset"], r["symbol"]
        if counter and i == 86:
            tokens = ("7raw_vec12handle_error",)
        addend = 68 if i == 64 else -4
        check((r["width"], r["kind"], r["addend"]) == (4, kind, addend) and
              offset >= previous+4 and offset in inst, "field metadata")
        check(all(t in symbol for t in tokens) and raw[offset:offset+4] == bytes(4), f"wrong symbol or operand {i} {symbol} {tokens}")
        previous = offset
        check(syms.setdefault(symbol, address) == address, "redirected symbol")
        if i != 86:  # Explicit Layout error boundary is the same slot as the standard Vec error.
            check(dests.setdefault(address, symbol) == symbol, "ambiguous reference")
        op = inst[offset]
        if kind in (2, 9):
            check(op.mnemonic == ("lea" if kind == 2 else "call") and op.disp_size == 4 and
                  op.address+op.disp_offset == offset and "rip" in op.op_str, "RIP operand")
        else:
            check(op.mnemonic == "call" and op.imm_size == 4 and op.address+op.imm_offset == offset,
                  "direct call")
        value = address + addend - (START+offset)
        struct.pack_into("<i", placed, offset, value)
        rows.append(dict(offset=offset, symbol_va=address, linked_destination=address+addend+4,
                         value=value))
    check(set(dests) == set(DIRECT) | set(SLOTS) | {MEMCPY, PLT, TABLE}, "edge coverage")
    check(raw[0x15ed:0x15f5] == bytes.fromhex("bf080000004c89e6"), "tier error layout arguments")
    return bytes(placed), rows


def tables(record):
    check(record["table"] == bytes(100).hex() and len(record["table_relocations"]) == 25,
          "whole compiler table section")
    starts = {row.address for row in instructions(bytes.fromhex(record["body"])).values()}
    result, cases = bytearray(), []
    for i, r in enumerate(record["table_relocations"]):
        offset = 4*i
        check((r["offset"], r["width"], r["kind"], r["symbol"]) ==
              (offset, 4, 2, ".text.deploy"), "table field")
        # Both tables merge into one section. The second base starts at byte 72.
        value = START + r["addend"] - (TABLE+offset)
        target = TABLE + (0 if i < 18 else 72) + value
        check(target-START in starts, "case destination")
        result.extend(struct.pack("<i", value))
        cases.append(target)
    return bytes(result), cases


def corruptions(r, expected, linked_table, frame):
    raw, rel = bytes.fromhex(r["body"]), r["relocations"]
    trials = 0
    for i in range(len(rel)):
        for key, value in [("addend", -3), ("kind", 1), ("width", 8), ("offset", rel[i]["offset"]+1),
                           ("symbol", rel[(i+1) % len(rel)]["symbol"] if
                            rel[(i+1) % len(rel)]["symbol"] != rel[i]["symbol"] else "wrong")]:
            changed = rel.copy()
            changed[i] = dict(changed[i], **{key: value})
            must_fail(lambda: require_equal(expected, place(raw, changed)[0]))
            trials += 1
    for i in range(25):
        fields = r["table_relocations"].copy()
        fields[i] = dict(fields[i], addend=fields[i]["addend"] + 1)
        must_fail(lambda: require_equal(linked_table, tables(dict(r, table_relocations=fields))[0]))
        trials += 1
    controls = {"field_changes": trials}
    for key, compared, observed in [("placed", place(raw, rel)[0], expected),
                                    ("tables", tables(r)[0], linked_table),
                                    *[(k, bytes.fromhex(r["compiled_frame"][k]), frame[k])
                                      for k in ("cfa", "cie", "lsda")]]:
        controls[key] = reject_mutations(lambda b: require_equal(compared, b), observed)
    return controls


def assess(image, build, counter):
    expected, frame = image.body(START, END-START), image.frame(START)
    plain_frame = plain(frame)
    check(frame["range"] == END-START and frame["lsda"] and len(frame["sites"]) == 28, "target frame")
    linked_table = section(image, ".rodata", TABLE, 100)
    rows = []
    for probe in (build, counter):
        raw = bytes.fromhex(probe["body"])
        check(all(plain_frame[k] == probe["compiled_frame"][k]
                  for k in (*unwind.FIELDS, "sites", "filters")), "unwind mismatch")
        placed, edges = place(raw, probe["relocations"], probe is counter)
        table, landings = tables(probe)
        require_equal(table, linked_table)
        stats = bp.compare(raw, expected, probe["relocations"])
        if probe is build:
            require_equal(placed, expected)
            check(stats["relocation_qualified"] and stats["raw_equal_bytes"] == 5746 and
                  stats["non_relocation_bytes"] == 5744, "unexpected comparison")
        else:
            diff = [i for i, (a, b) in enumerate(zip(placed, expected)) if a != b]
            check(not stats["relocation_qualified"] and diff == stats["non_relocation_difference_offsets"]
                  and len(diff) == 13 and diff[0] == 0x4b9 and diff[-1] == 0x4df, "negative comparison")
        rows.append(dict(body_sha256=sha(raw), placed_sha256=sha(placed), comparison=stats,
                         instructions=len(instructions(raw)), edges=edges, landings=landings))
    by_name = build["helpers"]
    helpers = {}
    for rel, edge in zip(build["relocations"], rows[0]["edges"], strict=True):
        va, symbol = edge["linked_destination"], rel["symbol"]
        if va not in DIRECT:
            continue
        helper = by_name[symbol]
        observed = image.frame(va)
        target = image.body(va, observed["range"])
        body = bytes.fromhex(helper["body"])
        qualified = bp.compare(body, target, helper["relocations"]) if len(body) == len(target) else None
        helpers[hex(va)] = dict(symbol=symbol, bytes=len(body), target_bytes=len(target),
                                comparison=qualified, frame_diff=unwind.differences(
                                    helper["compiled_frame"], plain(observed)))
    check({int(v,16) for v in helpers} == set(DIRECT) and len(by_name) == len(helpers), "helper projections")
    matched = [k for k, v in helpers.items() if v["comparison"] and v["comparison"]["relocation_qualified"]
               and not v["frame_diff"]]
    check(len(matched) == 11, "unexpected helper coverage")
    return dict(start=START, end=END, target_body_sha256=sha(expected), target_hex=expected.hex(),
                target_frame=plain_frame, xrefs=xrefs(image), table_va=TABLE,
                table_sha256=sha(linked_table), build=build, negative=counter,
                accepted=rows[0], rejected=rows[1], helpers=helpers, matching_helpers=matched,
                controls=corruptions(build, expected, linked_table, frame)), linked_table


def registry(record, table):
    prefix = HERE.relative_to(ROOT).as_posix()
    evidence = prefix+"/records.json"
    uid = "node115-i3924-ad23-hipdeploy-29467e0"
    common = dict(target="node115", component="action-dispatch", evidence=evidence)
    code = dict(id=uid, label="HIP-3 central deployment gate, owned clone and dispatch",
                start=START, end=END, source_kind="first-party clean-room rebuild",
                boundary_basis="Complete #115 FDE, ThinLTO STT_FUNC, two callers, two tables and unwind",
                source=dict(path=prefix+"/bodies.bin", encoding="binary", offset=0, length=END-START,
                            body_sha256=record["accepted"]["body_sha256"]),
                target_body_sha256=record["target_body_sha256"],
                relocations=dict(path=evidence, pointer=["record", "build", "relocations"]), **common)
    data = []
    for offset, size, label in [(0, 72, "outer"), (72, 28, "proxy")]:
        digest = sha(table[offset:offset+size])
        data.append(dict(id=uid+"-"+label, label="HIP-3 deploy "+label+" jump table", section=".rodata",
                         address=TABLE+offset, size=size, target_body_sha256=digest,
                         source_kind="rustc 1.95.0 PC32 cells at #115 VAs",
                         boundary_basis="Contiguous signed table, compiler fields and all instruction starts",
                         source=dict(path=prefix+"/tables.bin", encoding="binary", offset=offset, length=size,
                                     body_sha256=digest), relocations=None, **common))
    return dict(schema_version=1, windows=[code]), dict(schema_version=1, windows=[], data_windows=data)


def fingerprint():
    return {name: sha((HERE/name).read_bytes()) for name in SOURCES}


def inputs():
    # The earlier reader changed TLS relaxation. This packet has no TLS
    # fields. The third revision adds a check on nested shard lists.
    revisions = {
        BASE: "a29e766ea5a54284e84f0ce173593f92564bb27319b6037d627f9d174b18570f",
        "9a2a6afe921c4a56ff61f620fda1fd5f4cac156f":
            "5fd412405de352a2564ece719eea60f9b542b9c4f53251aecc63a5519a2723a4",
        "3ec973d625a1aced38545d4d46000651ed099323":
            "47d46555eb6ba96faa3517831b33989fe6317d57f08cae1dbf04432791f73d7f",
    }
    check(sha(Path(bp.__file__).read_bytes()) in revisions.values(), "byte comparator revision")
    files = [HARNESS/"Cargo.lock", HARNESS/"Cargo.toml",
             *[ROOT/"tools"/name for name in ("unwind_compare_115.py", "x86_115.py",
                                               "elf_index.py", "fde_extents.py")]]
    return {**{f.relative_to(ROOT).as_posix(): sha(f.read_bytes()) for f in files},
            "tools/byte_progress.py": revisions}


def rebuild(image, work):
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in rust and "LLVM version: 22.1.2" in rust and
          "host: x86_64-unknown-linux-gnu" in rust, "use rustc 1.95.0 Linux x86-64")
    check(sha((HARNESS/"Cargo.lock").read_bytes()) == LOCK, "allocator lock")
    dest = work/"target"
    subprocess.run(CARGO, cwd=HARNESS, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(dest)))
    deps = dest/"release/deps"
    with tempfile.TemporaryDirectory(dir=work) as stage:
        tmp = Path(stage)
        first = compile_probe(tmp/"a", deps)
        second = compile_probe(tmp/"b", deps)
        check(first == second, "nonreproducible full compilation")
        counter = compile_probe(tmp/"counter", deps, True)
        report, table = assess(image, first, counter)
        exe = tmp/"fixtures"
        cmd = [*RUST, "--cfg", "fixtures", "deploy.rs", "-o"]
        subprocess.run([*cmd, str(exe)], cwd=HERE, check=True)
        vectors, counts = differential(x86_115.Image(image.data), exe)
    doc = dict(target_sha256=SHA, reference_commit=BASE, target=unwind.TARGET,
               rust=rust, python=platform.python_version(), capstone=capstone.__version__,
               pyelftools=elftools.__version__, cargo_build=CARGO, fixture_command=cmd+["$TMP/fixtures"],
               source_files=fingerprint(), inputs=inputs(), anchors=anchors(image), record=report,
               vectors_sha256=sha(vectors), differential=counts)
    return doc, bytes.fromhex(first["body"]), table, vectors


def replay(image):
    doc = bp.loads_evidence((HERE/"records.json").read_bytes())
    bodies = (HERE/"bodies.bin").read_bytes()
    table = (HERE/"tables.bin").read_bytes()
    vectors = (HERE/"vectors.tsv").read_bytes()
    check(doc["target_sha256"] == SHA and doc["source_files"] == fingerprint() and
          doc["inputs"] == inputs() and doc["anchors"] == anchors(image), "stale evidence")
    check(validate_projection(x86_115.Image(image.data), vectors) == doc["differential"], "stale vectors")
    record = doc["record"]
    expected, data = assess(image, record["build"], record["negative"])
    check(record == expected and data == table and bytes.fromhex(record["build"]["body"]) == bodies and
          doc["vectors_sha256"] == sha(vectors), "stored comparison")
    return doc, bodies, table, vectors


def main():
    p = argparse.ArgumentParser(description=__doc__)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument("--write", action="store_true", help="rebuild and refresh packet files")
    modes.add_argument("--static", action="store_true", help="recheck saved comparisons without rustc")
    p.add_argument("--emit-shard", action="store_true", help="write the code registration shard")
    args = p.parse_args()
    image = read_target()
    work = ROOT/"work"/"hipdeploy"
    work.mkdir(exist_ok=True, parents=True)
    print(HERE.name, "RE-010 #3924 | Linux x86-64 node #115", SHA, flush=True)
    doc, bodies, table, vectors = replay(image) if args.static else rebuild(image, work)
    record = doc["record"]
    code, data = registry(record, table)
    for name, blob in [("records.json", encode(doc)), ("bodies.bin", bodies), ("tables.bin", table),
                       ("vectors.tsv", vectors), ("data-shard.json", encode(data))]:
        if args.write:
            (HERE/name).write_bytes(blob)
        check((HERE/name).read_bytes() == blob, name+" differs")
    if args.emit_shard:
        SHARD.write_bytes(encode(code))
    if SHARD.is_file():
        check(bp.loads_evidence(SHARD.read_bytes()) == code, "code shard differs")
    print("byte_progress.py", sha(Path(bp.__file__).read_bytes()))
    print("reference", BASE, "| checks", "static replay" if args.static else "two builds, counter and fixtures")
    print(doc["rust"].strip())
    print("Python", doc["python"], "Capstone", doc["capstone"], "pyelftools", doc["pyelftools"])
    stat = record["accepted"]["comparison"]
    print(hex(START), hex(END), stat["raw_equal_bytes"], "/", stat["bytes"], "raw,",
          stat["non_relocation_bytes"], "outside", len(record["build"]["relocations"]), "fields,",
          "25 table cells, CIE CFA and 28 LSDA sites equal")
    print("counter mismatches", record["rejected"]["comparison"]["non_relocation_difference_offsets"])
    print("negative controls", record["controls"])
    print("unregistered direct callee comparisons with equal code outside fields and frame",
          len(record["matching_helpers"]), "/", len(record["helpers"]))
    print("differential", doc["differential"])
    print("bodies.bin", sha(bodies), "tables.bin", sha(table), "vectors.tsv", sha(vectors))


if __name__ == "__main__":
    main()
