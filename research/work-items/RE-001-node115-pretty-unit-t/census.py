"""Offline node 115 Pretty JSON variant writers comparison. Run from the checkout root."""
import csv
import shutil
import hashlib
import json
from pathlib import Path
import os
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import unwind_compare_115 as unwind
from fde_extents import fde_extents

HERE = Path(__file__).resolve().parent.relative_to(ROOT)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-pretty-unit-t-"

START = 0x4593000
NODE = Path("artifacts/node/115/hl-node")
DEST = {"format_escaped_str_contents": 0x46708b0, "do_reserve_and_handle": 0x43bd910,
        "6ESCAPE": 0x64e13d8, "HEX_DIGITS": 0x64e13e0, "memcpy": 0x64df508,
        "12handle_error": 0x64df498, "11finish_grow": 0x43bd550}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(test=False):
    functions = {}
    with TemporaryDirectory(dir="work") as out:
        vendor = ROOT / "src/node-runtime/vendor"
        tmp = Path(out)
        shutil.copyfile(HERE / "Cargo.toml.in", tmp / "Cargo.toml")
        shutil.copyfile(HERE / "Cargo.lock", tmp / "Cargo.lock")
        shutil.copytree(HERE / "src", tmp / "src")
        shutil.copytree(vendor / "serde_json-1.0.154", tmp / "json")
        src = tmp / "json/src/ser.rs"
        if not (sha(src.read_bytes()) == "f2b8cc0b97e30c49dbc58698fa22c14a7d56ea616cdb57b067835a59af49a75f"):
            raise AssertionError()
        lines = src.read_text().splitlines(keepends=True)
        if not (lines[2078].startswith("fn format_escaped_str_contents<")):
            raise AssertionError()
        lines.insert(2078, "#[inline(never)]\n")
        if not (lines[2068].startswith("fn format_escaped_str<")):
            raise AssertionError()
        lines.insert(2068, "#[inline(always)]\n")
        src.write_text("".join(lines) + "\n" + (HERE / "add.rs").read_text())
        cmd = ["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
               "--config", f'source.vendored.directory="{vendor}"']
        args = ["--offline", "--locked", "-j", "2", "--target", "x86_64-unknown-linux-gnu",
                "--manifest-path", tmp / "Cargo.toml"]
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(out).resolve()),
                   RUSTFLAGS=f"-C save-temps --remap-path-prefix={ROOT}=/src --remap-path-prefix={tmp.resolve()}=/probe")
        if test:
            subprocess.run(cmd + ["test"] + args, env=env, check=True)
        subprocess.run(cmd + ["build", "--release"] + args, env=env, check=True)
        deps = Path(out) / "x86_64-unknown-linux-gnu/release/deps"
        for path in sorted(deps.glob("pretty_tag_probe-*.pretty_tag_probe.*rcgu.o")):
            obj = unwind.Object(path.read_bytes())
            for names, sh, offset, size in obj.functions():
                for name in names:
                    for key, va in [("6quoted", START), ("format_escaped_str_contents", 0x46708b0),
                                    ("do_reserve_and_handle", 0x43bd910)]:
                        if key not in name:
                            continue
                        if not (offset == 0 and size == len(obj.section(sh)) and va not in functions):
                            raise AssertionError()
                        refs = [(p, k, obj.symbol(y), d) for p, (k, y, d) in sorted(obj.relocations(sh).items())]
                        functions[va] = name, obj.section(sh), refs, obj.frame(sh, offset)
    if not (set(functions) == {START, 0x46708b0, 0x43bd910}):
        raise AssertionError()
    return functions


def rip(code, va, pos):
    return va + pos + 4 + struct.unpack_from("<i", code, pos)[0]


def measure():
    node = NODE.read_bytes()
    if not (sha(node) == SHA):
        raise AssertionError()
    fdes = {f["start"]: f for f in fde_extents(node)[1] if f["section"] == ".text"}
    with open("research/work-items/RE-001-node115-fde-residual-ledger-s3/residual.tsv") as f:
        row, = [r for r in csv.reader(f, delimiter="\t") if r[0] == hex(START)]
    if not (not row[-1] and not row[3] and int(row[1], 16) == fdes[START]["end"] == START+145):
        raise AssertionError()
    if not (fdes[0x46b9320]["end"] == 0x46bae39):
        raise AssertionError()
    table = 0x7d701c
    if not (rip(node[0x46b933f-4096:0x46b9346-4096], 0x46b933f, 3) == table):
        raise AssertionError()
    if not ([i for i, d in enumerate(struct.unpack_from("<78i", node, table)) if table+d == 0x46ba391] == [18]):
        raise AssertionError()
    block = node[0x46ba391-4096:0x46ba3a5-4096]
    if not (block[:6].hex() == "488b3e488d35" and rip(block, 0x46ba391, 6) == 0x7d9f88):
        raise AssertionError()
    if not (block[10:16].hex() == "ba01000000e8" and rip(block, 0x46ba391, 16) == START):
        raise AssertionError()
    if not (node[0x7d9f88:0x7d9f89] == b"t"):
        raise AssertionError()
    with NODE.open("rb") as file:
        elf = ELFFile(file)
        for key, delta in [(".text", 4096), (".rodata", 0)]:
            sec = elf.get_section_by_name(key)
            if not (sec["sh_addr"] - sec["sh_offset"] == delta):
                raise AssertionError()
        rels = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_offset"] in (0x64e13d8, 0x64e13e0, 0x64df498, 0x64df508)}
        for got, va in [(0x64e13d8, 0x946dcc), (0x64e13e0, 0x946ecc), (0x64df498, 0x141e264)]:
            if not (rels[got]["r_info_type"] == 8 and rels[got]["r_addend"] == va):
                raise AssertionError()
        copy = rels[0x64df508]
        if not (copy["r_info_type"] == 6 and elf.get_section_by_name(".dynsym").get_symbol(copy["r_info_sym"]).name == "memcpy"):
            raise AssertionError()
    escapes = bytearray(b"u"*32 + bytes(224))
    for i, ch in zip([8, 9, 10, 12, 13, 34, 92], b'btnfr"\\', strict=True):
        escapes[i] = ch
    if not (node[0x946dcc:0x946ecc] == escapes):
        raise AssertionError()
    if not (node[0x946ecc:0x946edc] == b"0123456789abcdef"):
        raise AssertionError()
    objects = build(True)
    if not (objects == build()):
        raise AssertionError()
    image = unwind.Image(node, unwind.TARGET_NAMES)
    rows = []
    for va, count in [(START, 3), (0x46708b0, 10), (0x43bd910, 3)]:
        name, body, refs, frame = objects[va]
        end = fdes[va]["end"]
        if not (len(body) == end - va and len(refs) == count):
            raise AssertionError()
        original = image.frame(va)
        cause = unwind.cause(frame, original)
        if not (cause == ("padding" if va == 0x43bd910 else "equal")):
            raise AssertionError()
        if not (unwind.cause(dict(frame, range=len(body)-1), original) == "range"):
            raise AssertionError()
        target = node[va-4096:end-4096]
        fields, destinations = [], []
        for p, kind, sym, d in refs:
            dest, = [value for key, value in DEST.items() if key in sym]
            if not (kind in (4, 9) and d == -4 and body[p:p+4] == bytes(4)):
                raise AssertionError()
            if not (rip(target, va, p) == dest):
                raise AssertionError()
            if not ((kind == 4 and dest in fdes) or (kind == 9 and dest in rels)):
                raise AssertionError()
            if dest in objects:
                if not (objects[dest][0] == sym):
                    raise AssertionError()
            fields.append(dict(offset=p, kind=kind, width=4, addend=d))
            destinations.append(dict(symbol=sym, destination=hex(dest)))
        cmp = byte_progress.compare(body, target, fields)
        if not (cmp["relocation_qualified"] and cmp["relocation_bytes"] == count*4):
            raise AssertionError()
        bad = bytearray(target)
        bad[0] ^= 1
        if not (not byte_progress.compare(body, bad, fields)["relocation_qualified"]):
            raise AssertionError()
        for field, ref in zip(fields, destinations, strict=True):
            bad = bytearray(target)
            bad[field["offset"]] ^= 1
            if not (byte_progress.compare(body, bad, fields)["relocation_qualified"]):
                raise AssertionError()
            if not (rip(bad, va, field["offset"]) != int(ref["destination"], 16)):
                raise AssertionError()
        r = dict(start=va, end=end, symbol=name, fde=hex(fdes[va]["fde"]), source_offset=0,
                 target_body_sha256=sha(target), source_body_sha256=sha(body), comparison=cmp,
                 relocations=fields, destinations=destinations, unwind=cause,
                 source_cfa=frame["cfa"].hex(), target_cfa=original["cfa"].hex())
        if va != START:
            r["source_hex"] = body.hex()
        rows.append(r)
    return objects[START][1], dict(target_sha256=SHA, records=rows[:1], existing_helpers=rows[1:],
                                   summary=byte_progress.summarize([rows[0]["comparison"]]))


def build_delta(records, bodies_sha, census_sha):
    bodies, ev = str(HERE / "bodies.bin"), str(HERE / "census.json")
    windows = []
    for i, r in enumerate(records):
        a, end = r["start"], r["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{a:x}", label="serde_json 1.0.154 pretty quoted unit tag writer (t)",
            component="action-wire", dependency="vendored-crates",
            target="node115", start=a, end=end, target_body_sha256=r["target_body_sha256"],
            source=dict(path=bodies, encoding="binary", offset=0,
                        length=end-a, body_sha256=r["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO object, serde_json formatter probe",
            boundary_basis="Full ELF FDE and complete compiler FUNC with matching entry xref and dispatcher literal",
            evidence=ev, relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    if not (__debug__):
        raise AssertionError()
    blob, doc = measure()
    print(doc["summary"])
    for name, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=1)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        else:
            if not (data == (HERE / name).read_bytes()):
                raise AssertionError(name)
