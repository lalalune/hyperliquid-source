"""Compare compiler-produced Rust TypeIds with node 115 data only."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile
import tomllib

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TRIPLE = "x86_64-unknown-linux-gnu"
PROBES = ("errorstack_type", "ssl_type", "io_type")


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def scan(node):
    with node.open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == TARGET
        elf = ELFFile(f)
        assert not elf.get_section_by_name(".symtab")
        assert not elf.get_section_by_name(".debug_info")
        rs = elf.get_section_by_name(".rodata")
        ro = rs.data()
        rb = rs["sh_addr"]
        ds = elf.get_section_by_name(".data.rel.ro")
        rel = ds.data()
        tb = ds["sh_addr"]
        files = {rb + m.start(): m.group() for m in re.finditer(
            rb"/home/ubuntu/hl/code_Mainnet/z_vendor/openssl(?:-sys)?/src/[a-zA-Z0-9_/]+\.rs", ro)}
        locations = []
        for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
            if r["r_info_type"] != 8 or r["r_addend"] not in files:
                continue
            p = r["r_offset"] - tb
            if not 0 <= p <= len(rel)-24:
                continue
            size, line, col = struct.unpack_from("<QII", rel, p+8)
            path = files[r["r_addend"]]
            if len(path) == size:
                locations.append([path.decode().split("z_vendor/")[1], line, col,
                                  hex(r["r_offset"]), hex(r["r_addend"])])
    assert len(locations) == 14 and len(files) == 5
    strings = [rb"_ZN.{0,32}openssl", rb"_R[a-zA-Z0-9]{1,45}openssl",
               rb"openssl-[0-9a-f]{16}", rb"openssl-0\.10\.\d+", rb"openssl::[a-z:_]+",
               rb"openssl[^\x00]{0,64}Cargo\.(toml|lock)"]
    assert not any(re.search(pattern, ro) for pattern in strings)
    return sorted(locations), ro, rb


def releases(cache, locations):
    coords = sorted(set(tuple(row[:3]) for row in locations))
    assert len(coords) == 10
    passing = {}
    all_rows = {}
    archives = json.loads((PACKET/"archives.json").read_text())
    assert len(archives) == 43
    for name, expected in archives.items():
        stem = name.removesuffix(".crate")
        package, version = stem.rsplit("-", 1)
        blob = (cache/name).read_bytes()
        assert digest(blob) == expected, name
        hits = []
        minimum = None
        with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
            manifest = tomllib.loads(tar.extractfile(f"{stem}/Cargo.toml").read().decode())
            if package == "openssl":
                minimum = manifest["dependencies"]["ffi"]["version"]
            for file, line, col in coords:
                crate, path = file.split("/", 1)
                if package != crate:
                    continue
                src = tar.extractfile(f"{stem}/{path}").read().decode().splitlines()
                prefix = ("call_once(" if crate == "openssl-sys" else
                          "assert!(" if path == "src/ssl/bio.rs" else "unwrap(")
                hits.append(line <= len(src) and src[line-1][col-1:].startswith(prefix))
        all_rows[stem] = {"matches": hits, "minimum_sys": minimum}
        if all(hits):
            passing.setdefault(package, []).append((version, minimum))
    pairs = [(v, s) for v, limit in passing["openssl"]
             for s, _ in passing["openssl-sys"]
             if tuple(map(int, s.split("."))) >= tuple(map(int, limit.split(".")))]
    assert len(pairs) == 10
    return all_rows, pairs


def build(cache, root, mode, seed, v, s, locks):
    ident = f"{v.split('.')[-1]}-{s.split('.')[-1]}-{seed}"
    key = f"{mode}/{ident}"
    target = root / (("target-" if mode == "variants" else "local-") + seed)
    work = root / mode / ident
    work.mkdir(parents=True, exist_ok=True)
    shutil.copytree(PACKET/"probe", work, dirs_exist_ok=True)
    manifest = (work/"Cargo.toml").read_text().replace("0.10.73", v).replace("0.9.109", s)
    cargo = ["cargo", "+1.95.0"]
    triple = ["--target", TRIPLE]
    if mode == "vendored":
        triple = []
        vendor = work/"z_vendor"
        vendor.mkdir(exist_ok=True)
        manifest += "\n[patch.crates-io]\n"
        for name, version in (("openssl", v), ("openssl-sys", s)):
            stem = f"{name}-{version}"
            tree = vendor/name
            if tree.exists():
                raise ValueError(f"please choose a fresh build directory, {tree} exists")
            with tarfile.open(cache/(stem+".crate")) as tar:
                tar.extractall(vendor, filter="data")
            (vendor/stem).rename(tree)
            manifest += f'{name} = {{ path = "z_vendor/{name}" }}\n'
    (work/"Cargo.toml").write_text(manifest)
    shutil.copyfile(PACKET/(seed+".lock"), work/"Cargo.lock")
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), OPENSSL_STATIC="0")
    base = ["--manifest-path", str(work/"Cargo.toml"), "--offline"]
    subprocess.run(cargo+["metadata", "--format-version", "1"]+base,
                   stdout=subprocess.DEVNULL, check=True, env=env)
    assert digest((work/"Cargo.lock").read_bytes()) == locks[key], key
    output = subprocess.check_output(cargo+["build"]+base+
                                     ["--locked", "--release", "--message-format=json"]+triple,
                                     env=env, text=True)
    parts = [json.loads(x) for x in output.splitlines() if x.startswith("{")]
    lib, = [Path(x["filenames"][0]) for x in parts
            if x["reason"] == "compiler-artifact" and x["target"]["name"] == "openssl"]
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--target", TRIPLE, "-Copt-level=3",
                    "--crate-type=lib", "--emit=obj", "-Ldependency="+str(lib.parent),
                    "-Ldependency="+str(target/"release/deps"), "--extern", "openssl="+str(lib),
                    str(work/"src/lib.rs"), "-o", str(work/"ids.o")], check=True, env=env)
    raw = (work/"ids.o").read_bytes()
    obj = ELFFile(io.BytesIO(raw))
    probes = {}
    for probe in PROBES:
        body = obj.get_section_by_name(".text."+probe).data()
        assert len(body) == 14
        rela = obj.get_section_by_name(".rela.text."+probe)
        rel, = rela.iter_relocations()
        assert (rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (6, 2, -4)
        symbol = obj.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
        section = obj.get_section(symbol["st_shndx"])
        assert section.name == ".rodata.cst16"
        off = symbol["st_value"]
        probes[probe] = {"offset": off, "type_id": section.data()[off:off+16].hex(),
                         "unlinked_sha256": digest(body)}
    return {"object_sha256": digest(raw), "rlib": lib.name, "probes": probes}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--node", type=Path, default=Path("artifacts/node/115/hl-node"))
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--build-dir", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    locations, ro, base = scan(args.node)
    versions, pairs = releases(args.cache, locations)
    print("Source Location records", len(locations), "verified archives", len(versions),
          "compatible version pairs", len(pairs))
    locks = json.loads((PACKET/"locks.json").read_text())
    stored = None if args.build_dir else json.loads((PACKET/"survey.json").read_text())
    results = {}
    for mode in ("variants", "vendored"):
        for seed in ("published", "later"):
            for v, s in pairs:
                key = f"{mode}/{v.split('.')[-1]}-{s.split('.')[-1]}-{seed}"
                item = (build(args.cache, args.build_dir.resolve(), mode, seed, v, s, locks)
                        if args.build_dir else stored["results"][key])
                for probe in PROBES:
                    rec = item["probes"][probe]
                    needle = bytes.fromhex(rec["type_id"])
                    assert len(needle) == 16
                    rec["hits"] = []
                    pos = ro.find(needle)
                    while pos >= 0:
                        rec["hits"].append(hex(base + pos))
                        pos = ro.find(needle, pos+1)
                    assert rec["hits"] == (["0x451540"] if probe == "io_type" else [])
                    assert bytes([needle[0]^1])+needle[1:] not in ro
                results[key] = item
                print(key, item["rlib"], *(item["probes"][name]["hits"] for name in PROBES),
                      flush=True)
    assert len(results) == len(locks) == 40
    report = {"target": TARGET, "locations": locations, "releases": versions, "results": results}
    data = (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()
    if args.out:
        args.out.write_bytes(data)
    else:
        assert data == (PACKET/"survey.json").read_bytes()
    print("Distinct OpenSSL TypeIds", len({r["probes"][p]["type_id"]
          for r in results.values() for p in PROBES[:2]}))
    print("SHA256", digest(data))


if __name__ == "__main__":
    main()
