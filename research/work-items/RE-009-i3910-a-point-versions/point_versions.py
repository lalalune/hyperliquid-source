"""RE-009 point task source-location comparison, with no byte credit."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-009-i3910-a-root-release/verify_root.py"
spec = importlib.util.spec_from_file_location("reader_elf", BASE)
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
v, check = q.v, q.check
WORK = ROOT / "work/storage-a"
TABLE = 0x6449510
SITES = [0x2B2BE60, 0x2B2D620, 0x2B2CF40, 0x2B16F30, 0x2B1CBC0, 0x2B182B0, 0x2B2EA10]
OFFSETS = [0x420, 0x20, 0x30]
VERSIONS = ("1.52.3", "1.53.1")
PROBE = ROOT / "research/work-items/RE-009-node115-archive-joins/probe.rs"


def table(img, va):
    entries = [img.got[va+i] for i in range(0, 56, 8)]
    offsets = list(struct.unpack("<3Q", img.read(".data.rel.ro", va + 56, 24)))
    return entries, offsets


def body(img, start):
    return img.read(".text", start, img.frames[start]["end"] - start)


def locate(img):
    tables = []
    section = img.sections[".data.rel.ro"]
    for addr in img.got:
        if not 0 <= addr-section["address"] <= section["size"]-80:
            continue
        if not all(addr+i in img.got for i in range(0, 56, 8)):
            continue
        entries, offsets = table(img, addr)
        if offsets == OFFSETS and all(e in img.frames for e in entries):
            tables.append(addr)
    check(len(tables) == 1, "unique point task")
    return tables[0]


def describe(img, va, native=False):
    entries, offsets = table(img, va)
    check(offsets == OFFSETS and len(set(entries)) == 7, "point table shape")
    if native:
        spawn = 0x2B3DDB0
        data = body(img, spawn)
        check(data[0xc1:0xc4] == b"\x48\x8d\x35" and
              v.rel32(data, spawn, 0xc4) == va == TABLE and entries == SITES,
              "point spawn binding")
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    rows = []
    for slot, method in enumerate(entries):
        start = method
        code = body(img, start)
        if len(code) == 5 and code[0] == 0xe9:
            start = v.rel32(code, start, 1)
            code = body(img, start)
        sites = []
        end = start
        for ins in dis.disasm(code, start):
            end = ins.address + ins.size
            if (ins.mnemonic != "lea" or len(ins.operands) != 2 or
                    ins.operands[1].mem.base != cs.x86.X86_REG_RIP):
                continue
            p = end + ins.operands[1].mem.disp
            if p not in img.got:
                continue
            path, line, col = q.literal(img, p)
            if "/src/runtime/" not in path:
                check(native and path == "db/src/block_reader.rs" and
                      (line, col) == (29, 26), "reader location")
                continue
            site = dict(file=path.split("/src/runtime/")[-1], line=line, column=col)
            if native:
                site.update(instruction=ins.address, record=p, path_sha256=v.sha(path.encode()))
            sites.append(site)
        check(end == start + len(code), "undecoded tail")
        row = dict(slot=slot, length=len(code), locations=sorted(sites, key=key))
        if native:
            row.update(start=start, sha256=v.sha(code))
        rows.append(row)
    return rows


def key(site):
    return site["file"], site["line"], site["column"]


def score(target, source):
    def sites(rows):
        return sorted((r["slot"], *key(s)) for r in rows for s in r["locations"])
    a, b = sites(target), sites(source)
    check(len(a) == len(b) == 9, "location count")
    return sum(x == y for x, y in zip(a, b))


def compile_task(version):
    check(version in VERSIONS, "version")
    dest = WORK / ("archive-" + version)
    dest.mkdir(parents=True, exist_ok=True)
    for name in ("Cargo.toml", "Cargo.lock"):
        data = (HERE / (name + ".in")).read_text()
        if version == VERSIONS[0]:
            data = data.replace("net-utils/vendor/tokio-1.53.1", "node115-db/vendor/tokio-1.52.3")
            data = data.replace("1.53.1", "1.52.3")
        (dest / name).write_text(data)
    (dest / "probe.rs").write_bytes(PROBE.read_bytes())
    out = WORK / "joins"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                    "--manifest-path", dest / "Cargo.toml", "--target-dir", out,
                    "--bin", "block-join", "-j4", "--", "-C", "codegen-units=1",
                    "-C", "link-arg=-Wl,--emit-relocs"], cwd=ROOT, check=True,
                   env=dict(os.environ, CXXFLAGS="-g0 -O0"))
    src = v.Image(out / "release/block-join")
    return describe(src, locate(src))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    img = v.Image(ROOT / "artifacts/node/115/hl-node", target=True)
    target = describe(img, TABLE, True)
    paths = [PROBE, HERE / "Cargo.lock.in", HERE / "Cargo.toml.in",
             ROOT / "src/node115-db/archive-block/async_reader.rs",
             ROOT / "src/node115-db/archive-block/reader.rs"]
    for vendor in ("node115-db/vendor/tokio-1.52.3", "net-utils/vendor/tokio-1.53.1"):
        for file in ("blocking/task.rs", "task/state.rs", "task/core.rs"):
            paths.append(ROOT / "src" / vendor / "src/runtime" / file)
    report = dict(sha256=v.SHA, table=TABLE, offsets=OFFSETS, target=target,
                  inputs={p.name if p.parent == HERE else str(p.relative_to(ROOT)): v.sha(p.read_bytes())
                          for p in paths}, builds={}, credited=False)
    print(v.SHA, "target", [row["length"] for row in target])
    for version in VERSIONS:
        rows = compile_task(version)
        count = score(target, rows)
        report["builds"][version] = dict(rows=rows, locations_agree=count)
        print(version, [row["length"] for row in rows], count, "of 9 Tokio locations")
    encoded = json.dumps(report, indent=2) + "\n"
    output = HERE / "records.json"
    if args.write:
        check(not output.exists(), "records already exist")
        output.write_text(encoded)
    else:
        check(output.read_text() == encoded, "stale records")


if __name__ == "__main__":
    main()
