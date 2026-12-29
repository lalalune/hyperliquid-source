"""Rebuild and compare two public return layouts against node #115's identity precompile."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ARCHIVES = {"36.0.0": "8f0c233cebfe38897e81f6d4513bc33ab66f03ae6591b3b23842006069991a13",
            "36.0.1": "d78062232777c3810df00dc6460a37502edb122be68c51963f6c90703bc80d10"}
FDE = (0x5c3b440, 0x5c3b52d)
TARGET_BODY_SHA = "809a1bb2f336125779cea0385d224494e51f7c6962df0bb1060d9c592b142d68"
SYMBOL = re.compile(r"\.text\._ZN15revm_precompile8identity19identity_precompile17h[0-9a-f]{16}E")
FEATURES = ["blst", "c-kzg", "portable", "secp256k1", "std"]
MACHINE = "x86_64-unknown-linux-gnu"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def dependencies(harness):
    pinned = ROOT / "research/work-items/RE-002-node115-vendor-census/gcc-revm4003"
    for name in ("Cargo.toml", "Cargo.lock"):
        require((harness/name).read_bytes() == (pinned/name).read_bytes(), name + " differs from harness")
    build = harness / "target" / MACHINE / "release"
    fingerprints = build / ".fingerprint"
    candidates = [json.loads(p.read_text(encoding="utf-8")) for p in fingerprints.glob("revm-precompile-*/lib-revm_precompile.json")]
    candidates = [r for r in candidates if json.loads(r["features"]) == FEATURES and r["rustflags"] == ["-C", "overflow-checks=yes"]]
    require(len(candidates) == 1, "expected one release harness with pinned features and overflow checks")
    cfg = candidates[0]
    libs = {}
    for ident in fingerprints.glob("*/lib-*"):
        if ident.suffix:
            continue
        lib = build/"deps"/("lib" + ident.name[4:] + "-" + ident.parent.name.rsplit("-", 1)[1] + ".rlib")
        if lib.is_file():
            key = int.from_bytes(bytes.fromhex(ident.read_text(encoding="utf-8")), "little")
            require(key not in libs, "ambiguous rlib fingerprint")
            libs[key] = lib
    args = ["rustc", "+1.95.0", "--edition", "2021", "--crate-name", "revm_precompile", "--crate-type", "lib",
            "--emit=obj", "--target", MACHINE, "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "codegen-units=1",
            "-L", "dependency="+str(build/"deps"), "-L", "dependency="+str(harness/"target/release/deps")]
    for name in FEATURES:
        args.extend(["--cfg", f'feature="{name}"'])
    for _, name, _, key in cfg["deps"]:
        args.extend(["--extern", f"{name}={libs[key]}"])
    return args


def source_tree(archive, version, work):
    package = "revm-precompile-" + version
    content = archive.read_bytes()
    require(sha(content) == ARCHIVES[version], "registry archive checksum mismatch")
    with tarfile.open(archive) as tar:
        files = {m.name[len(package)+1:]: tar.extractfile(m).read() for m in tar
                 if m.isfile() and m.name.startswith(package+"/src/")}
        metadata = json.loads(tar.extractfile(package+"/.cargo_vcs_info.json").read())
        tar.extractall(work, filter="data")
    return files, metadata


def object_body(obj):
    image = obj.read_bytes()
    names = [s for s in sections(image) if SYMBOL.fullmatch(s["name"])]
    require(len(names) == 1, "expected one identity_precompile section")
    sec = names[0]
    syms = subprocess.check_output(["nm", "-S", obj], text=True).splitlines()
    matches = [r.split() for r in syms if r.endswith(" "+sec["name"][6:])]
    require(len(matches) == 1 and int(matches[0][0], 16) == 0 and int(matches[0][1], 16) == sec["size"],
            "ELF symbol and object section disagree")
    return image[sec["offset"]:sec["offset"]+sec["size"]]


def stores(body, work, register, start=0):
    path = work/"disasm.bin"
    path.write_bytes(body)
    listing = subprocess.check_output(["objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-Mintel",
                                       "-w", "--adjust-vma="+hex(start), str(path)], text=True)
    matches = []
    for line in listing.splitlines():
        parts = line.split("\t")
        if len(parts) != 3 or not re.match(r"mov(?:ups|aps)?\s+(?:XMMWORD|QWORD) PTR \["+register+r"(?:\+0x[0-9a-f]+)?\],", parts[2]):
            continue
        matches.append({"va_or_section_offset": parts[0].strip().rstrip(":"), "bytes": parts[1].strip(),
                        "instruction": " ".join(parts[2].split())})
    return {"size": len(body), "sha256": sha(body), "output_stores": matches}


def measure(cache, work, harness):
    work.mkdir(parents=True, exist_ok=True)
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == NODE, "wrong target")
    sec = {s["name"]: s for s in sections(image)}
    offset = FDE[0] - sec[".text"]["address"] + sec[".text"]["offset"]
    target = image[offset:offset + FDE[1]-FDE[0]]
    require(sha(target) == TARGET_BODY_SHA, "wrong target FDE slice")
    versions, trees = {}, {}
    build = dependencies(harness)
    for version in ARCHIVES:
        package = "revm-precompile-"+version
        tree, vcs = source_tree(cache/(package+".crate"), version, work)
        trees[version] = tree
        obj = work/(version+".o")
        subprocess.run(build+[str(work/package/"src/lib.rs"), "-o", str(obj)], check=True)
        versions[version] = {"archive_sha256": ARCHIVES[version], "vcs": vcs,
                             "source_file_count": len(tree), "body": stores(object_body(obj), work, "r14")}
    old, new = trees.values()
    differing = sorted(k for k in old.keys()|new.keys() if old.get(k) != new.get(k))
    # Verify every recorded fork coordinate against the actual target and both archives.
    prior = json.loads((ROOT/"research/work-items/RE-002-node115-private-forks-provenance/records.json").read_text(encoding="utf-8"))
    require(prior["target"]["sha256"] == NODE, "incorrect location record target")
    data, ro = sec[".data.rel.ro"], sec[".rodata"]
    rela = sec[".rela.dyn"]
    references = {addr: ptr for addr, kind, ptr in struct.iter_unpack("<QQq", image[rela["offset"]:rela["offset"]+rela["size"]])
                  if kind == 8}
    observed = collections.Counter()
    for loc in prior["forks"]["revm-precompile"]["locations"]:
        va = int(loc["loc_va"], 16)
        ptr = references[va]
        n, line, col = struct.unpack_from("<QII", image, va-data["address"]+data["offset"]+8)
        ptr_off = ptr-ro["address"]+ro["offset"]
        require((n, line, col) == (loc["str_len"], loc["line"], loc["col"]) and ptr == int(loc["str_va"], 16),
                "target Location differs")
        path = loc["file"]
        require(image[ptr_off:ptr_off+n].endswith(("z_forks/revm-precompile/"+path).encode()), "bad target path")
        require(old[path] == new[path], "recorded source file differs between candidates")
        source_line = old[path].decode().splitlines()[line-1]
        require(0 < col <= len(source_line), "coordinate outside source line")
        observed[path] += 1
    result = {"target": NODE, "extent": [hex(n) for n in FDE], "target_body": stores(target, work, "rdi", FDE[0]),
              "candidates": versions, "differing_src_files": differing, "observed_coordinates_by_file": dict(observed)}
    for version, extra in (("36.0.0", True), ("36.0.1", False)):
        output = versions[version]["body"]["output_stores"]
        require(any("[r14+0x50]" in r["instruction"] for r in output), "reservoir store absent")
        require(any("[r14+0x58],0x0" in r["instruction"] for r in output) == extra, "wrong candidate refill store")
    require(differing == ["src/interface.rs"], "other source differences")
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--cache", type=Path, required=True)
    cli.add_argument("--work", type=Path, required=True)
    cli.add_argument("--harness", type=Path, required=True)
    cli.add_argument("--check", action="store_true")
    args = cli.parse_args()
    result = measure(args.cache.resolve(), args.work.resolve(), args.harness.resolve())
    if args.check:
        require(json.loads((HERE/"records.json").read_text(encoding="utf-8")) == result, "retained results differ")
        print("PASS two builds, ELF layout discriminator, complete FDE hash, 34 target coordinates")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
