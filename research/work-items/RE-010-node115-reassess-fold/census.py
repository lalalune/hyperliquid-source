"""Check the ReassessFees leaf fold and both cleanup calls on node 115."""
import argparse
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind
from byte_progress import compare, digest, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-reassess-fold-"
FOLD = 0x24e61b0
DROPS = (0x2301d70, 0x24accf0)
SLOTS = {0x64e4d10: 0x5962540, 0x64df4a0: 0x635de30}
FREE = "_rjem_je_sdallocx"
VEC = "drop_in_place$LT$alloc..vec..Vec"
RELEASE = "7cleanup7release"
SELECT = "8selector6select"
RESUME = "_Unwind_Resume"
FIELDS = [
    (191, 4, SELECT, 0x2beafb0), (286, 9, "8grow_one", 0x64e4d10),
    (404, 9, FREE, 0x64df4a0), (479, 9, FREE, 0x64df4a0),
    (489, 4, RELEASE, DROPS[0]), (497, 4, RESUME, 0x63f0a50),
    (508, 4, VEC, DROPS[1]), (516, 4, RESUME, 0x63f0a50),
]
DROP_FIELDS = [(i, 9, FREE, 0x64df4a0) for i in (32, 117)]
CARGO = ["cargo", "+1.95.0"]
FLAGS = ["--quiet", "--locked", "--offline", "--lib", "-j4"]


def build(mode):
    # The existing locked bridge probe already supplies the complete dependency set.
    base = ROOT / "research/work-items/RE-002-node115-rayon-bridge-jobs"
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp) / "probe"
        (path / "src").mkdir(parents=True)
        (path / "jem").mkdir()
        manifest = (base / "Cargo.toml").read_text(encoding="utf-8").replace(
            '"vendor/', '"../../../research/work-items/RE-002-node115-rayon-bridge-jobs/vendor/')
        (path / "Cargo.toml").write_text(manifest + '\n[lib]\ncrate-type = ["cdylib"]\n', encoding="utf-8")
        (path / "Cargo.lock").write_bytes((base / "Cargo.lock").read_bytes())
        jem = base.parent / "RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"
        (path / "jem/Cargo.toml").write_text(
            (base / "jem/Cargo.toml").read_text(encoding="utf-8").split("path =")[0] + 'path = "lib.rs"\n', encoding="utf-8")
        (path / "jem/lib.rs").write_text(jem.read_text(encoding="utf-8") + """
type Entry = ([u8; 20], Vec<[u64; 19]>);
pub fn extend(rows: &mut Vec<Entry>, r: Entry) { rows.push(r) }
""", encoding="utf-8")
        src = (HERE / "fold.rs").read_text(encoding="utf-8")
        if mode == "native":
            src = src.split("use rayon::iter::plumbing::Folder;")[0] + (HERE / "native.rs").read_text(encoding="utf-8")
        if mode == "control":
            src = src.replace('extern "C" fn release', 'fn release')
        (path / "src/lib.rs").write_text(src, encoding="utf-8")
        env = dict(os.environ, CARGO_TARGET_DIR=str(path / "target"), RUSTFLAGS="")
        if mode == "test":
            subprocess.run(CARGO + ["test", *FLAGS], cwd=path, env=env, check=True)
            return
        env["RUSTFLAGS"] = "-C link-arg=-Wl,--unresolved-symbols=ignore-all"
        subprocess.run(CARGO + ["rustc", *FLAGS, "--release", "--", "-Csave-temps",
                                "-Ccodegen-units=7", "-Cllvm-args=--import-instr-limit=120"],
                       cwd=path, env=env, check=True)
        found = {}
        for obj in (path / "target/release/deps").glob("bridge_jobs.bridge_jobs.*.rcgu.o"):
            blob = obj.read_bytes()
            elf = ELFFile(io.BytesIO(blob))
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                name = sym.name
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                if mode == "native":
                    if "6Folder12consume_iter" not in name:
                        continue
                elif name != "fold" and not any(tag in name for tag in [SELECT, RELEASE, VEC]):
                    continue
                idx = sym["st_shndx"]
                sec = elf.get_section(idx)
                body = sec.data()
                require(sym["st_value"] == 0 and sec.name == ".text." + name and
                        sym["st_size"] == len(body) and name not in found, "FUNC extent")
                table = elf.get_section_by_name(".rela" + sec.name)
                require(table["sh_info"] == idx, "RELA section")
                fields = []
                for r in table.iter_relocations():
                    ref = elf.get_section(table["sh_link"]).get_symbol(r["r_info_sym"])
                    symbol = ref.name or elf.get_section(ref["st_shndx"]).name
                    fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                       addend=r["r_addend"], symbol=symbol))
                frame = None if SELECT in name else unwind.Object(blob).frame(idx, 0)
                found[name] = (body, fields, frame)
        return found


def extent(im, start, size):
    require(im.fdes[start]["end"] == start + size, "FDE extent")
    data = im.body(start, size)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(sum(i.size for i in cs.disasm(data, start)) == size, "decode")
    return data


def dest(data, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", data, offset)[0]


def anchors(im):
    for slot, addr in SLOTS.items():
        require(im.slots[slot] == hex(addr) and addr in im.fdes, "GOT")
    offset = im._offset(".plt", 0x63f0a50)
    stub = im.data[offset:offset+6]
    require(stub[:2] == b"\xff\x25" and dest(stub, 0x63f0a50, 2) == 0x64ee178, "PLT")
    elf = ELFFile(io.BytesIO(im.data))
    table = elf.get_section_by_name(".rela.plt")
    r, = [r for r in table.iter_relocations() if r["r_offset"] == 0x64ee178]
    require(r["r_info_type"] == 7 and r["r_addend"] == 0 and
            elf.get_section(table["sh_link"]).get_symbol(r["r_info_sym"]).name == RESUME, "resume")
    edges = []
    for a, n, i, target in [(0x2d55bf0, 314, 35, 0x231f240), (0x231f240, 913, 178, 0x29fada0),
                             (0x29fada0, 997, 174, FOLD), (FOLD, 520, 190, 0x2beafb0)]:
        data = extent(im, a, n)
        require(data[i] == 232 and dest(data, a, i+1) == target and target in im.fdes, "call")
        edges.append(dict(start=a, end=a+n, call=a+i, target=target, window=data[i-16:i+5].hex()))
    return edges


def check(a, body, fields, data):
    spec = FIELDS if a == FOLD else DROP_FIELDS
    for field, (off, kind, name, addr) in zip(fields, spec, strict=True):
        require((field["offset"], field["width"], field["kind"], field["addend"]) ==
                (off, 4, kind, -4) and name in field["symbol"], "RELA role")
        require(body[off:off+4] == bytes(4) and dest(data, a, off) == addr, "binding")
    metrics = compare(body, data, fields)
    require(metrics["relocation_qualified"], "body")
    return metrics


def reject(*args):
    try:
        check(*args)
    except ValueError:
        return
    raise ValueError("corruption accepted")


def record(im, a, name, compiled):
    body, fields, frame = compiled[name]
    size = 520 if a == FOLD else 131
    require(len(body) == size, "object size")
    data = extent(im, a, size)
    metrics = check(a, body, fields, data)
    target = im.frame(a)
    reason = unwind.cause(frame, target)
    require(reason in (("equal",) if a == FOLD else ("equal", "padding")) and
            frame["sites"] == target["sites"], "unwind")
    print(hex(a), len(body), "raw", metrics["raw_equal_bytes"], "outside",
          metrics["equal_non_relocation_bytes"], "/", metrics["non_relocation_bytes"],
          "frame", reason, frame["sites"])
    for i in range(size):
        reject(a, body, fields, data[:i] + bytes([data[i] ^ 1]) + data[i+1:])
    for i, field in enumerate(fields):
        altered = list(fields)
        altered[i] = dict(field, symbol="other")
        reject(a, body, altered, data)
    if a == FOLD:
        for i, other in [(489, DROPS[1]), (508, DROPS[0])]:
            wrong = data[:i] + struct.pack("<i", other - a - i - 4) + data[i+4:]
            require(compare(body, wrong, fields)["relocation_qualified"], "wrong-peer setup")
            reject(a, body, fields, wrong)

    def dump(f):
        return {k: v.hex() if isinstance(v, bytes) else v for k, v in f.items()}

    return dict(start=a, end=a+size, symbol=name, relocations=fields, comparison=metrics,
                targets=[r[3] for r in (FIELDS if a == FOLD else DROP_FIELDS)],
                source_hex=body.hex(), source_body_sha256=digest(body),
                target_hex=data.hex(), target_body_sha256=digest(data),
                frame=dump(frame), target_frame=dump(target), unwind=reason)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    row, = records
    window = dict(id=WINDOW_PREFIX + format(FOLD, "x"), label="ReassessFees Rayon folder consume_iter",
                  component="foundation", dependency="vendored-crates", target="node115",
                  start=FOLD, end=row["end"], target_body_sha256=row["target_body_sha256"],
                  boundary_basis="Complete #115 FDE, bridge edge, matching FUNC and unwind",
                  source_kind="Rayon 1.10.0 Folder with independent filter and cleanup model",
                  evidence=census,
                  source=dict(path=bodies, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
                  relocations=dict(path=census, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={bodies: bodies_sha, census: census_sha})


def signature(data):
    # Preserve all paths and alias relationships across checkout roots.
    ids = {}

    def index(match):
        return f"<{ids.setdefault(match.group(), len(ids))}>"

    doc = json.loads(data)
    for group in [*doc["records"], *doc["helpers"], doc["native"], doc["control"]]:
        for entry in [group, *group["relocations"]]:
            if "symbol" in entry:
                name = re.sub(r"(?<=17h)[0-9a-f]{16}(?=E(?:\.llvm\.[0-9]+)?$)", index, entry["symbol"])
                entry["symbol"] = re.sub(r"(?<=\.llvm\.)[0-9]+$", index, name)
    return doc


def main(write):
    im = unwind.load_target()
    require(digest(im.data) == SHA, "node identity")
    print(HERE.name, SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    edges = anchors(im)
    compiled = build("normal")
    require(compiled == build("normal"), "repeat build")
    body, fields, _ = compiled["fold"]
    selector, release, drop = [fields[i]["symbol"].removeprefix(".text.") for i in (0, 4, 6)]
    stub, refs, _ = compiled[selector]
    require(stub == b"\xff\x25" + bytes(4) and
            refs == [dict(offset=2, width=4, kind=9, addend=-4, symbol="query")], "selector shim")
    row = record(im, FOLD, "fold", compiled)
    row["source_offset"] = 0
    helpers = [record(im, a, name, compiled) for a, name in zip(DROPS, [release, drop])]
    print("Rejected 782 byte flips, 12 symbol changes and two wrong cleanup destinations")
    bad, rel, frame = build("control")["fold"]
    diff = compare(bad, im.body(FOLD, 520), rel)["non_relocation_difference_offsets"]
    require(len(bad) == 520 and diff == [493, 494, 495, 496] and
            (483, 10, 495, 1) in frame["sites"] and rel[5]["offset"] == 497 and
            rel[5]["kind"] == 9 and "panic_in_cleanup" in rel[5]["symbol"], "Rust ABI control")
    print("Rust ABI control", len(bad), diff, frame["sites"])
    (name, (native, refs_native, fr)), = build("native").items()
    require(name.startswith("_ZN5rayon4iter8plumbing6Folder12consume_iter") and
            native == bad and fr["sites"] == frame["sites"] and
            all("ListVecFolder" in refs_native[i]["symbol"] for i in [4, 6]) and
            "panic_in_cleanup" in refs_native[5]["symbol"], "native Rayon control")
    print("Rayon Folder::consume_iter reproduces the Rust ABI control and extra landing pad")
    doc = dict(node_sha256=SHA, edges=edges, slots=SLOTS, records=[row], helpers=helpers,
               selector_shim=dict(body=stub.hex(), relocations=refs),
               native=dict(symbol=name, body=native.hex(), relocations=refs_native, sites=fr["sites"]),
               control=dict(body=bad.hex(), relocations=rel, sites=frame["sites"], differences=diff))
    for path, data in [(HERE / "bodies.bin", body),
                       (HERE / "census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if write:
            path.write_bytes(data)
        if path.name == "census.json":
            require(signature(path.read_bytes()) == signature(data), "archive census.json")
        else:
            require(path.read_bytes() == data, "archive " + path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    if args.test:
        build("test")
    else:
        main(args.write)
