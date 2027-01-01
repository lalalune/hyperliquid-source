"""Rebuild only the version variants identified by compare.py and test compiler sections."""
import argparse
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tomllib

HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE.parent / "RE-002-node115-serde-json-shared-link/rebuild.py"))
H = P["CENSUS"] / "harness"
TRIPLE = "x86_64-unknown-linux-gnu"
digest = P["digest"]


def compile_crate(root, version):
    """Run in a fresh root per variant. rustc may share the dependency target."""
    directory = root / ("v" + version.split(".")[-1])
    shutil.copytree(H, directory)
    manifest = directory / "bin_sjb/Cargo.toml"
    original = manifest.read_text()
    assert original.count("1.0.154") == 1
    manifest.write_text(original.replace("1.0.154", version))
    env = dict(os.environ, RUSTFLAGS="-C save-temps")
    cargo = ["cargo", "+1.95.0"]
    subprocess.run([*cargo, "update", "--offline", "-p", "serde_json", "--precise", version],
                   cwd=directory, env=env, check=True)
    cmd = [*cargo, "build", "--locked", "--offline", "--release", "--target", TRIPLE,
           "--target-dir", root / "target", "--message-format=json"]
    deps = root / "target" / TRIPLE / "release/deps"
    before = {f: (f.stat().st_mtime_ns, f.stat().st_size)
              for f in sorted(deps.glob("hl_node115_sjb_bin-*.d"))} if deps.is_dir() else {}
    out = subprocess.check_output(cmd, cwd=directory, env=env)
    # The target may contain earlier versions. Capture only objects from this invocation.
    assert any(x.get("reason") == "compiler-artifact" and not x["fresh"]
               and x["target"]["name"] == "hl_node115_sjb_bin"
               for x in map(json.loads, out.splitlines()))
    deps = root / "target" / TRIPLE / "release/deps"
    # Only dep-info files this invocation created or rewrote name its
    # unit: the shared target may hold earlier versions' .d files,
    # and picking the newest by mtime alone captures a stale unit's
    # objects if one was touched (or carries a future mtime).
    units = [f for f in sorted(deps.glob("hl_node115_sjb_bin-*.d"))
             if before.get(f) != (f.stat().st_mtime_ns, f.stat().st_size)]
    stem = max(units, key=lambda f: f.stat().st_mtime_ns).stem
    archive = directory / "objects"
    archive.mkdir()
    for obj in sorted(deps.glob(stem + ".*.rcgu.o")):
        shutil.copyfile(obj, archive / obj.name)


def role(name):
    return re.sub(r"17h[0-9a-f]{16}E(?:\.llvm\.\d+)?$", "E", name)


def verify_inputs(directory, row):
    version = row["version"]
    for src in sorted(H.rglob("*")):
        if src.is_file() and src != H / "Cargo.lock":
            expected = src.read_bytes()
            if src == H / "bin_sjb/Cargo.toml":
                expected = expected.replace(b"1.0.154", version.encode())
            assert (directory / src.relative_to(H)).read_bytes() == expected
    lock = (H / "Cargo.lock").read_bytes()
    assert digest(lock) == P["LOCK"]
    expected = tomllib.loads(lock.decode())
    package, = [p for p in expected["package"] if p["name"] == "serde_json"]
    assert package["version"] == "1.0.154"
    package.update(version=version, checksum=row["crate_sha256"])
    current = (directory / "Cargo.lock").read_bytes()
    assert tomllib.loads(current.decode()) == expected
    return digest(current)


def probe(directory, row, census):
    lock_hash = verify_inputs(directory, row)
    details = {r["id"]: r for r in census["window_details"]}
    wanted = {role(x["source_symbol"]) for x in details.values()}
    files = [f for f in sorted((directory / "objects").glob("hl_node115_sjb_bin-*.rcgu.o"))
             if f.name.split(".")[1].startswith(("hl_node115_sjb_bin", "serde", "alloc",
                                                "core", "std-", "itoa", "ryu"))
             and f.read_bytes()[:4] == b"\x7fELF"]
    assert len({f.name.split(".")[0] for f in files}) == 1
    objects, _ = P["T"]["objects"](files)
    matches = defaultdict(list)
    for name, (obj, symbol) in objects.items():
        method = role(name)
        if symbol["st_info"]["type"] != "STT_FUNC" or method not in wanted:
            continue
        body = obj.get_section(symbol["st_shndx"]).data()
        if len(body) != symbol["st_size"] or symbol["st_value"]:
            continue
        key = digest(body)
        matches[key, method].append((obj, symbol))
    counts, bodies, groups = Counter(), set(), Counter()
    for w in census["windows"]:
        detail = details[w["id"]]
        method = role(detail["source_symbol"])
        key = w["source"]["body_sha256"]
        table, idx = w["relocations"]["pointer"]
        expected = [(x["offset"], x["kind"], x["addend"]) for x in census[table][idx]]
        for obj, symbol in matches[key, method]:
            if [(j, k, a) for j, k, a, s in P["fields"](obj, symbol)] == expected:
                bodies.add(key)
                counts[detail["crate"]] += 1
                groups[key, method] += 1
                break
        else:
            raise ValueError((row["version"], w["id"], method))
    assert len(bodies) == 160 and counts == {"serde_json": 799, "serde_core": 479}
    print(row["version"], lock_hash, len(bodies), "bodies", dict(counts), flush=True)
    return dict(version=row["version"], lock_sha256=lock_hash, bodies=len(bodies), fdes=counts), groups


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    sites = (HERE / "comparison.json").read_bytes()
    assert digest(sites) == "8d53df17a12ef7b9d4b9e7f5c1fb6c110045a4eee042feece970e244511c82b6"
    original = (P["CENSUS"] / "windows.json").read_bytes()
    assert digest(original) == P["WINDOWS"]
    census = json.loads(original)
    assert census["target_binary"]["sha256"] == P["S"]["TARGET"]
    groups, variants = None, []
    for row in json.loads(sites)["releases"]:
        if row["missing_or_blank"]:
            continue
        if args.build:
            compile_crate(root, row["version"])
        record, current = probe(root / ("v" + row["version"].split(".")[-1]), row, census)
        assert groups is None or current == groups
        groups = current
        variants.append(record)
    result = dict(target_sha256=P["S"]["TARGET"], census_sha256=P["WINDOWS"], variants=variants,
                  templates=[dict(sha256=h, role=method, fdes=n) for (h, method), n in sorted(groups.items())])
    data = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    path = HERE / "templates.json"
    if args.write:
        path.write_bytes(data)
    assert path.read_bytes() == data
    print(digest(data), path.name)


if __name__ == "__main__":
    main()
