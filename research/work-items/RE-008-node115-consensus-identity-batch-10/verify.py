"""RE-008 #3926. Recompile the timer, signed wrappers and packed time writers."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
sys.path.insert(0, str(BASE / "RE-008-node115-consensus-signing-bindings"))
from verify import Object, Target, SHA, ROOT, compare, check, sha

PREVIOUS = BASE / "RE-008-i3926-signing-admit-timer-115"
SOURCE = ROOT / "src/node115-consensus/src/timeout_flow/timer.rs"
ALLOC = BASE / "RE-008-node115-consensus-identity-batch-8/allocator.rs"
WRITER = BASE / "RE-008-node115-consensus-signing-bindings/write.rs"
TIME = ROOT / "src/node115-certificate-caller/src/packed_time.rs"
PATH = "node/src/consensus/timer.rs"
ENC = "z_forks/bincode-fork/src/enc/write.rs"
FLAGS = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "--edition=2021",
         "-Copt-level=3", "-Coverflow-checks=yes"]
OBJ = ["--crate-type=rlib", "-Crelocation-model=pie", "-Clto=off", "--emit=obj"]
BUILD = [
    FLAGS + ["--crate-name=i3926_signed"] + OBJ + ["-o", "signed.o", "signed.rs"],
    FLAGS + ["--crate-name=i3926_timer", "--crate-type=cdylib", "-Clto=thin", "-Csave-temps",
             "-Ccodegen-units=1", "--out-dir", "tmp", PATH, "-Clink-arg=-Wl,--allow-shlib-undefined"],
    FLAGS + ["--crate-name=cs_bincode_enc", "-Ccodegen-units=1",
             "-Cllvm-args=-inline-cold-callsite-threshold=90"] + OBJ + ["-o", "time.o", ENC]]
GLOBAL = "#[global_allocator]\nstatic ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;"


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        for file in (ALLOC, SOURCE):
            shutil.copyfile(file, path / file.name)
        signed = (PREVIOUS / "consensus_signing_admit.rs").read_text()
        check(signed.count(GLOBAL) == 1, "allocator declaration")
        (path / "signed.rs").write_text(signed.replace(GLOBAL, "mod allocator;"))
        lines = (HERE / "probe.rs").read_text().splitlines()
        i, = [i for i, line in enumerate(lines) if "Timer::new(" in line]
        check(i <= 16, "timer call")
        lines[i] = " " * 29 + lines[i].lstrip()
        lines[i:i] = [""] * (16-i)
        (path / PATH).parent.mkdir(parents=True)
        (path / PATH).write_text("\n".join(lines)+"\n")
        (path / ENC).parent.mkdir(parents=True)
        shutil.copyfile(TIME, (path / ENC).with_name("packed_time.rs"))
        (path / ENC).write_bytes(WRITER.read_bytes()+b"\n"+(PREVIOUS / "packed_time_alt.rs").read_bytes())
        for cmd in BUILD:
            subprocess.run(cmd, check=True, cwd=path)
        timer, = (path / "tmp").glob("i3926_timer.i3926_timer.*.o")
        return {"timer": timer.read_bytes(), "signed": (path / "signed.o").read_bytes(),
                "time": (path / "time.o").read_bytes()}


def section_for(obj, row):
    if row["unit"] != "time":
        return obj.function(row["name"], row["length"])
    token = "time290_" + row["name"].split("_")[-1]
    wrapper, = [i for sym, kind, i, _, _ in obj.syms if kind == 2 and token in sym]
    (_, typ, add, sym, idx, value), = obj.relocs(wrapper)
    check((typ, add, value) == (4, -4, 0), "writer wrapper")
    check("civil_encode_alt" in sym and (sym, idx) == obj.function(sym, row["length"]), "time writer")
    return sym, idx


def check_location(obj, idx, target, va, site):
    text = site["path"].encode()
    record = struct.pack("<QQII", 0, len(text), site["line"], site["col"])
    (off, kind, add, _, literal, val), = obj.relocs(idx)
    check((off, kind) == (0, 1) and obj.body(idx) == record, "compiled Location")
    check(target.read(".data.rel.ro", va, 24) == record, "target Location")
    check(obj.body(literal)[val+add:val+add+len(text)] == text ==
          target.read(".rodata", target.relative[va], len(text)), "file")


def check_import(target, slot, sym):
    table = target.sections[".rela.dyn"]
    data = target.read(".rela.dyn", table["address"], table["size"])
    (info, add), = [(info, add) for addr, info, add in struct.iter_unpack("<QQq", data) if addr == slot]
    check((info & 0xffffffff, add) == (6, 0), "GLOB_DAT")
    address = target.sections[".dynsym"]["address"] + (info >> 32) * 24
    offset, = struct.unpack("<I", target.read(".dynsym", address, 4))
    name = sym.encode() + bytes(1)
    check(target.read(".dynstr", target.sections[".dynstr"]["address"]+offset, len(name)) == name, sym)


DIRECT = {0x4e50c80: "Sleep", 0x63f0a50: "_Unwind_Resume", 0x57f54e0: "bsearch_small",
          0x57e8d40: "signing_digest_local", 0x2780660: "SignedStatus",
          0x5822910: "compact", 0x5822b90: "compact", 0x5821f30: "word32", 0x58220e0: "word32"}


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    old = json.loads((PREVIOUS / "records.json").read_text())
    check(old["target_sha256"] == SHA, "prior artifact")
    check(target.relative[0x64e87d8] == 0x4eca5d0, "timer constructor slot")
    check(target.relative[0x64e64b8] == 0x57e8bd0, "signer slot")
    original = (PREVIOUS / "bodies.bin").read_bytes()
    objects = build()
    second = build()
    records, rebuilt = [], bytearray()
    for row in old["records"]:
        start = row["start"]
        actual = target.body(start)
        check(len(actual) == row["length"] and sha(actual) == row["target_body_sha256"], "FDE")
        obj, repeat = (Object(builds[row["unit"]]) for builds in (objects, second))
        symbol, section = section_for(obj, row)
        check((symbol, section) == section_for(repeat, row), "repeat symbol")
        src = obj.body(section)
        relas = list(obj.relocs(section))
        check(src == repeat.body(section) and relas == list(repeat.relocs(section)), "repeat")
        offset = row["source_offset"]
        check(src == original[offset:offset+len(src)], "independent object vs prior excerpt")
        fields, sites, linked = [], [], bytearray(src)
        for rela, edge in zip(relas, row["resolved_sites"], strict=True):
            off, kind, add, sym, idx, value = rela
            dest = int(edge["resolved_va"], 16)
            check((off, kind, add) == (edge["offset"], edge["type"], -4), "RELA")
            check(src[off:off+4] == bytes(4), "placeholder")
            if edge["got_target_va"]:
                check(target.relative[dest] == int(edge["got_target_va"], 16), "RELATIVE")
            if kind == 2:
                if dest == 0x43b857:
                    check(obj.body(idx)[value:value+2] == target.read(".rodata", dest, 2) == b"\xc0\0", "panic format")
                else:
                    site, = [s for s in row["location_records"] if int(s["va"],16) == dest]
                    check_location(obj, idx, target, dest, site)
            if kind == 4:
                check(src[off-1] == 0xe8 and value == 0, "direct call")
                if start != 0x2786870:
                    check(DIRECT[dest] in sym, "direct role")
                if sym == "_Unwind_Resume":
                    check(target.read(".plt", dest, 2) == b"\xff\x25", "unwind PLT")
                else:
                    check(idx and dest in target.ends, "direct edge")
            if kind == 9:
                check(not idx and sym == edge["source_symbol"], "GOT symbol")
                if not edge["got_target_va"]:
                    check_import(target, dest, sym)
            struct.pack_into("<i", linked, off, dest+add-start-off)
            fields.append(dict(offset=off, type=kind, addend=add, width=4))
            sites.append(dict(symbol=sym, destination=dest, got_target=edge["got_target_va"]))
        cmp = compare(src, actual, fields)
        check(cmp == row["comparison"] and cmp["relocation_qualified"] and linked == actual, "prediction")
        check(not compare(bytes([src[0]^1])+src[1:], actual, fields)["relocation_qualified"], "opcode")
        for field in fields:
            bad = bytearray(linked)
            bad[field["offset"]] ^= 1
            check(compare(src, bad, fields)["relocation_qualified"] and bad != actual, "destination")
        print(hex(start), len(src), cmp["raw_equal_bytes"], "raw,", cmp["non_relocation_bytes"],
              "unmasked,", len(fields), "edges, exact prediction")
        if start == 0x2786870:
            continue
        records.append(dict(id=row["id"], name=row["label"], start=start, end=row["end"],
                            source_offset=len(rebuilt), source_symbol=symbol,
                            target_body_sha256=sha(actual), source_body_sha256=sha(src),
                            prediction_sha256=sha(linked), comparison=cmp, relocations=fields, sites=sites))
        rebuilt.extend(src)
    check(len(records) == 6 and len(rebuilt) == 2163, "new extents")
    result = dict(target_sha256=SHA, build=BUILD, source_sha256=sha(SOURCE.read_bytes()), records=records)
    for name, data in (("records.json", json.dumps(result, indent=2, sort_keys=True)), ("rebuilt.hex", rebuilt.hex())):
        dest = HERE / name
        if sys.argv[1:] == ["--write"]:
            dest.write_text(data+"\n")
        check(dest.read_bytes() == (data+"\n").encode(), name)
    print("PASS #115, six new windows and one existing control, two builds")


if __name__ == "__main__":
    main()
