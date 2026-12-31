"""RE-006 #3915. Distinguish the strict u64 search from adjacent priority searches."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREFIX = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE, END = 0x57f2fb0, 0x57f3092
EDGES = [
    (0x5a5dbc0, 0x5a5e1a7, 0x4dce320),
    (0x4dce320, 0x4dce3a4, BASE),
    (0x4dce320, 0x4dce3b7, BASE),
    (0x4dce320, 0x4dce3e3, 0x57f2c40),
    (0x4dce580, 0x4dce692, 0x57f2e20),
    (0x4dce580, 0x4dce6cc, 0x57f30a0),
    (0x4dce580, 0x4dce6ea, 0x57f30a0),
    (0x4dce580, 0x4dce700, 0x57f2e20),
]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                        "--lib", "--target-dir", tmp, "--", "-Csave-temps", "-Crelocation-model=pie"],
                       cwd=HERE, check=True)
        objects = [ELFFile(io.BytesIO(f.read_bytes())) for f in
                   Path(tmp).glob("release/deps/partition-*.partition*.rcgu.o")]
        result = {}
        for op in ("lower", "upper"):
            caller, = (o for o in objects if o.get_section_by_name(".text." + op))
            rel = caller.get_section_by_name(".rela.text." + op)
            row, = rel.iter_relocations()
            name = caller.get_section(rel["sh_link"]).get_symbol(row["r_info_sym"]).name
            check("alloc11collections9vec_deque" in name and "15partition_point17h" in name
                  and row["r_info_type"] == 4 and row["r_offset"] == 1
                  and row["r_addend"] == -4, op + " dispatch")
            obj, = (o for o in objects if o.get_section_by_name(".text." + name))
            symbol, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
            sec = obj.get_section(symbol["st_shndx"])
            check(sec.name == ".text." + name and symbol["st_info"]["type"] == "STT_FUNC"
                  and symbol["st_value"] == 0 and symbol["st_size"] == sec["sh_size"], name)
            check(not any(s["sh_type"] in ("SHT_REL", "SHT_RELA") and
                          s["sh_info"] == symbol["st_shndx"] for s in obj.iter_sections()), "relocations")
            result[op] = name, sec.data()
        return result


def compare(raw, target):
    check(len(raw) == len(target) == END - BASE, "extent")
    check(raw == target, "raw bytes")
    return byte_progress.compare(raw, target, [])


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("accepted corruption")


def overlap(entry, before):
    hits = [w for w in byte_progress.load_registry(ROOT)["windows"]
            if w["target"] == "node115" and w["start"] < END and BASE < w["end"]]
    check(hits == ([] if before else [entry]), "overlap or registry drift")
    print("overlap check passed", "before" if before else "after")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(node) == SHA, "digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("release: 1.95.0\n" in rust and "host: x86_64-unknown-linux-gnu" in rust, "rustc")
    print(HERE.name, SHA, sys.version.split()[0], elftools.__version__, capstone.__version__)
    print(rust.strip())
    builds = build(), build()
    check(builds[0] == builds[1], "unstable builds")
    name, raw = builds[0]["lower"]
    print("two fresh builds agree", name, "zero relocations")
    fdes = {f["start"]: f["end"] for f in fde_extents.eh_frame_records(node)[1]}
    check(fdes[BASE] == END, "target FDE")
    text = ELFFile(io.BytesIO(node)).get_section_by_name(".text")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def body(start):
        va, end = text["sh_addr"], fdes[start]
        check(va <= start < end <= va + text["sh_size"], "outside .text")
        offset = text["sh_offset"] + start - va
        return node[offset:offset+end-start]

    def edge(start, site, dest):
        calls = {a: (n, op, arg) for a, n, op, arg in decoder.disasm_lite(body(start), start)}
        check(dest in fdes and calls.get(site) == (5, "call", hex(dest)), "call site")

    for start, site, dest in EDGES:
        edge(start, site, dest)
        print(hex(start), hex(site), "->", hex(dest))
    target = body(BASE)
    stats = compare(raw, target)
    for i in range(len(raw)):
        changed = bytearray(target)
        changed[i] ^= 1
        reject(compare, raw, changed)
    reject(compare, builds[0]["upper"][1], target)
    reject(edge, 0x4dce320, 0x4dce3a4, 0x57f30a0)
    reject(edge, 0x4dce320, 0x4dce3b7, 0x57f2c40)
    print(hex(BASE), stats["raw_equal_bytes"], "raw equal, 226 flips, <= variant and 2 swapped calls rejected")
    record = dict(target_sha256=SHA, start=BASE, end=END, edges=EDGES, symbol=name,
                  relocations=[], comparison=stats, body_sha256=sha(raw))
    files = {"body.bin": raw, "records.json": (json.dumps(record, indent=2, sort_keys=True)+"\n").encode()}
    entry = dict(id="node115-range-partition-57f2fb0",
                 label="VecDeque partition_point, strict u64 lower bound on 24-byte rows",
                 component="orderbook", dependency="rust-alloc", target="node115",
                 start=BASE, end=END, target_body_sha256=sha(target), source_kind="sysroot-crate rebuild",
                 boundary_basis="Complete #115 FDE, two calls from 0x4dce320 and Rust 1.95.0 ThinLTO STT_FUNC",
                 source=dict(path=PREFIX+"/body.bin", encoding="binary", offset=0, body_sha256=sha(raw)),
                 evidence=PREFIX+"/records.json", relocations=None)
    if args.register:
        overlap(entry, True)
        for file, content in files.items():
            (HERE / file).write_bytes(content)
        shard = ROOT / "research/byte-windows/dep-rust-alloc-02.json"
        reg = json.loads(shard.read_bytes())
        reg["windows"].append(entry)
        shard.write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
        index = ROOT / "research/byte-windows.json"
        reg = json.loads(index.read_bytes())
        for file, content in files.items():
            reg["evidence_sha256"][PREFIX+"/"+file] = sha(content)
        index.write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    for file, content in files.items():
        check((HERE / file).read_bytes() == content, file)
    overlap(entry, False)


if __name__ == "__main__":
    main()
