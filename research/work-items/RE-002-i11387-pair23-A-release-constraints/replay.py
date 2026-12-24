#!/usr/bin/env python3
"""RE-002 #11387. Replay from the repository root. MIT."""
import argparse
import base64
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tomllib

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
TABLE = PACKETS / "RE-002-i11387-crate-version-table"
NODE = Path("src/hl-node")
LOCK = NODE / "Cargo.lock"
MANIFEST = NODE / "Cargo.toml"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LINUX = "x86_64-unknown-linux-gnu"
INDEX_HASH = "a343abfe0920240faca1b26235c5ed98fbfb6f53f4cc273f4404cd5e1fda0e0c"
sys.path.insert(0, str(TABLE.resolve()))
import published
import check_lock
import scan
import versions


def sha(b):
    return hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise ValueError(why)


def pin(path, value):
    b = path.read_bytes()
    need(sha(b) == value, f"input changed: {path}")
    return b


def dump(obj):
    return (json.dumps(obj, indent=1, sort_keys=True) + "\n").encode()


def timestamp():
    # A single specific, authenticated v4 signature. Its hashed subpackets are
    # issuer fingerprint (0x16 0x21 0x04 + 20 bytes) then creation time.
    asc = pin(Path("artifacts/node/115/hl-node.asc"),
              "39d8c909c183db929f9e6d2645a0e7a564a1aee1d04b346d4d293f2e44a519ca")
    raw = base64.b64decode(b"".join(asc.splitlines()[2:5]), validate=True)
    need(raw[:11] == bytes.fromhex("88750400160a001d162104") and raw[31:33] == b"\x05\x02",
         "signature packet layout")
    need(raw[11:31].hex().upper() == json.loads(Path("provenance/artifacts.json").read_bytes())[
        "signing_fingerprint"], "issuer")
    return datetime.fromtimestamp(int.from_bytes(raw[33:37], "big"), timezone.utc)


def observations(rows):
    elf = scan.Node()
    need(sha(elf.data) == TARGET, "wrong node")
    pos = versions.positions(elf)
    need(len(pos) == len(rows) == 131 and set(pos) == {r["directory"] for r in rows}, "rows")
    rel = elf.relocations()
    for r in rows:
        d, e = r["directory"], r["evidence"]
        need(sha(json.dumps(sorted(pos[d])).encode()) == e["positions_sha256"], f"locations {d}")
        x = e["example"]
        va, path = int(x["descriptor_va"], 16), int(x["path_va"], 16)
        ptr, size, line, col = struct.unpack("<QQII", elf.read(va, 24))
        need(rel[va] == (8, "", path) and ptr == 0 and
             elf.read(path, size).endswith(f"/z_vendor/{d}/{x['file']}".encode()) and
             (line, col) == (x["line"], x["column"]), f"descriptor {d}")
    from sites import verify_sites
    verify_sites(elf, rel, pos)
    return pos


# Only these direct edges are applied. Endpoints must refer to one observed
# directory each, apart from the explicit unversioned socket2 case.
EDGES = {
    "alloy-consensus": ["alloy-primitives", "alloy-eips"],
    "alloy-rpc-types-eth": ["alloy-consensus", "alloy-eips"],
    "ark-bn254": ["ark-ec"],
    "revm-context": ["revm-context-interface", "revm-bytecode", "revm-state"],
    "revm-handler": ["revm-context", "revm-interpreter"],
    "revm-inspector": ["revm-handler", "revm-interpreter"],
    "revm-interpreter": ["revm-state", "revm-bytecode"],
    "revm-state": ["revm-bytecode"],
    "jsonrpsee-core": ["jsonrpsee-types"],
    "serde": ["serde_core"],
    "tokio": ["mio", "socket2"],
}


def project(index, rows, pos, archives):
    """Retain an offline projection of the exact Cargo sparse records used."""
    out = {}
    for r in rows:
        n = r["crate"]
        sub = n[:2] + "/" + n[2:4] if len(n) > 3 else "3/" + n[0] if len(n) == 3 else str(len(n))
        raw = (index / sub / n).read_bytes().split(b"\0")
        records = {json.loads(b)["vers"]: b for b in raw if b.startswith(b"{")}
        out.setdefault(n, {})
        for v in r["versions"]:
            if v in out[n]:
                continue
            b = records[v]
            x = json.loads(b)
            need(x["name"] == n and x["vers"] == v, "index identity")
            y = {"archive_sha256": x["cksum"], "published": x["pubtime"],
                 "index_line_sha256": sha(b)}
            if n == "bzip2-sys":
                y["offers_static"] = "static" in (x["features"] | x.get("features2", {}))
            for dest in EDGES.get(n, []):
                edge, = [e for e in x["deps"] if (e.get("package") or e["name"]) == dest
                         and e["kind"] == "normal" and
                         (e["target"] is None or (n, dest) == ("tokio", "socket2"))]
                if n == "tokio":
                    need(edge["optional"] and set(x["features"]["net"]) >=
                         {"mio/net", "mio/os-ext", "mio/os-poll", "socket2"}, "Tokio net")
                    if dest == "socket2":
                        need(edge["target"].startswith('cfg(any(not(target_family = "wasm"),'),
                             "socket2 Linux edge")
                else:
                    need(not edge["optional"], "optional edge")
                y.setdefault("requires", {})[dest] = edge["req"]
            out[n][v] = y
    # Record source line equality only for the actual tested range/archives.
    for r in rows:
        if r["status"] != "range":
            continue
        n = r["directory"]
        for v in r["versions"]:
            label = f"{n}-{v}"
            y = out[n][v]
            if v in r["published"]["fits"] and (n != "jsonrpsee-core" or v not in ("0.26.0", "0.26.1")):
                continue
            path = archives / f"{label}.crate"
            pin(path, y["archive_sha256"])
            coords = sorted(pos[n])
            lines = published.archive_lines(path, label, {f for f, _, _ in coords})
            need(published.agreeing(lines, coords, published.fits_line) == len(coords), f"miss {label}")
            with tarfile.open(path) as tar:
                pkg = tomllib.loads(tar.extractfile(label + "/Cargo.toml").read().decode())["package"]
            need((pkg["name"], pkg["version"]) == (n, v), "archive manifest")
            y["license"] = pkg.get("license") or pkg["license-file"]
            texts = [lines(f)[i-1] for f, i, _ in coords]
            y["occupied_lines_sha256"] = sha(dump(texts))
            if n in OPS:
                y["site_operations"] = [operation(t) for t in texts]
    return out


def fits(req, version):
    need(re.fullmatch(r"[=^]\d+\.\d+\.\d+", req) and
         re.fullmatch(r"\d+\.\d+\.\d+", version), "unsupported edge")
    floor = tuple(map(int, req[1:].split(".")))
    actual = tuple(map(int, version.split(".")))
    if req[0] == "=":
        return floor == actual
    width = next((i+1 for i, x in enumerate(floor) if x), 3)
    return floor <= actual and floor[:width] == actual[:width]


OPS = {"arrayvec": ["subtract_capacity"], "socket2": ["assert_nonnegative_fd"],
       "alloy-rpc-types-eth": ["index_topic", "add_base_fee"]}


def operation(line):
    # Specific expressions on the four non-identical lines across our archives.
    for pattern, label in [(r"capacity\(\) - len", "subtract_capacity"),
                           (r"set_len\(len \+ n", "add_length"),
                           (r"assert!\(fd >= 0\)", "assert_nonnegative_fd"),
                           (r"as_raw_fd\(", "read_fd"), (r"topics\[idx\]", "index_topic"),
                           (r"\+ base_fee as u128", "add_base_fee"),
                           (r"^\s*//", "comment"), (r"let address =", "address_conversion"),
                           (r"let block_option =", "block_option")]:
        if re.search(pattern, line):
            return label
    raise ValueError("unclassified line")


def narrow(rows, index, when):
    live = {r["directory"]: list(r["versions"]) for r in rows}
    reasons = defaultdict(dict)
    def drop(n, v, why):
        live[n].remove(v)
        reasons[n][v] = why
        need(live[n], f"empty set: {n}")
    for r in rows:
        n = r["directory"]
        for v in list(live[n]):
            rec = index[r["crate"]][v]
            if n in OPS and rec["site_operations"] != OPS[n]:
                drop(n, v, "site operation differs from target: " + ",".join(rec["site_operations"]))
            elif datetime.fromisoformat(rec["published"]) > when:
                drop(n, v, "published after signature time")
            elif n == "bzip2-sys" and not rec["offers_static"]:
                drop(n, v, "does not expose static requested by librocksdb-sys")
    # Pairwise support in both directions, under a single public version
    # assumption for each named edge. Does not solve a complete Cargo graph.
    while True:
        before = sum(map(len, live.values()))
        for a, children in EDGES.items():
            for b in children:
                for v in list(live[a]):
                    req = index[a][v]["requires"][b]
                    if not any(fits(req, w) for w in live[b]):
                        drop(a, v, f"{b} {req} has no remaining candidate")
                for w in list(live[b]):
                    if not any(fits(index[a][v]["requires"][b], w) for v in live[a]):
                        drop(b, w, f"no remaining {a} accepts this version")
        if before == sum(map(len, live.values())):
            return live, reasons


def units(rows):
    base = ["cargo", "+1.95.0"]
    shared = ["--manifest-path", str(MANIFEST), "--frozen"]
    meta = json.loads(subprocess.check_output(base + ["metadata", "--format-version=1",
                                                      "--filter-platform", LINUX] + shared))
    # Ask Cargo to plan only. No compilation with RUSTC_BOOTSTRAP.
    g = json.loads(subprocess.check_output(base + ["build", "--release", "--target", LINUX,
        "--bin", "hl-node", "-Z", "unstable-options", "--unit-graph"] + shared,
        env=dict(os.environ, RUSTC_BOOTSTRAP="1")))
    pkgs = {p["id"]: p for p in meta["packages"]}
    names = {r["crate"] for r in rows} | {"librocksdb-sys"}
    out = {}
    for unit in g["units"]:
        if unit["target"]["kind"] != ["lib"] or unit["mode"] != "build":
            continue
        p = pkgs[unit["pkg_id"]]
        n, v = p["name"], p["version"]
        if n not in names:
            continue
        manifest = Path(p["manifest_path"]).relative_to(Path.cwd())
        root = manifest.parent
        identity = n + " " + v
        licenses = {f.name: sha(f.read_bytes()) for f in sorted(root.iterdir())
                    if f.is_file() and f.name.upper().startswith(("LICENSE", "COPYING", "UNLICENSE"))}
        item = out.setdefault(identity, {"manifest": str(manifest), "manifest_sha256": sha(manifest.read_bytes()),
            "license": p["license"], "license_files": licenses, "features": {}})
        need(item["manifest"] == str(manifest), "two paths for one package")
        platform = unit["platform"] or "host"
        need(platform in ("host", LINUX) and platform not in item["features"], "unexpected unit")
        item["features"][platform] = sorted(unit["features"])
    rocks = out["librocksdb-sys 0.11.0+8.1.1"]
    need(set(rocks["features"][LINUX]) >= {"static", "bzip2"}, "RocksDB selection")
    features = tomllib.loads(Path(rocks["manifest"]).read_text())["features"]
    need("bzip2-sys?/static" in features["static"] and "bzip2-sys" in features["bzip2"],
         "feature forwarding")
    return out


def replay(table, index, when, pos):
    rows = table["rows"]
    live, reasons = narrow(rows, index, when)
    locked = check_lock.lock_versions(LOCK)
    builds = units(rows)
    scores = json.loads(pin(TABLE / "published.json", table["inputs"][str(TABLE / "published.json")]))
    results = []
    for r, mapped in zip(rows, check_lock.check(table, locked), strict=True):
        n, d = r["crate"], r["directory"]
        local = {v: builds.get(n+" "+v) for v in sorted(locked.get(n, []))}
        matched = sorted(set(live[d]) & set(local))
        linux = [v for v in matched if local[v] and LINUX in local[v]["features"]]
        for v in r["versions"]:
            rec = index[n][v]
            if v in r["published"]["fits"]:
                pub = scores["crates"][n]["releases"][v]
                need(pub["sha256"] == rec["archive_sha256"] and pub["agreeing"] == len(pos[d]),
                     f"published score {d} {v}")
            elif r["status"] == "range":
                need("occupied_lines_sha256" in rec, "unscored range")
        results.append(dict(mapped, descriptor_va=r["evidence"]["example"]["descriptor_va"],
            locations=len(pos[d]), conditional=live[d], excluded=reasons[d], linux_candidates=linux,
            unit_keys=[n+" "+v for v in local if local[v]], target_features="unresolved"))
    metrics = dict(locations=sum(map(len, pos.values())), rows=len(results),
        admitted=sum(len(r["versions"]) for r in rows),
        conditional=sum(map(len, live.values())), narrowed=len([v for v in reasons.values() if v]),
        conditional_singletons=sum(len(v)==1 for v in live.values()),
        observed_lock=Counter(r["verdict"] for r in results),
        conditional_lock=sum(bool(set(r["conditional"]) & set(r["lock"])) for r in results),
        conditional_linux=sum(bool(r["linux_candidates"]) for r in results),
        occupied_archive_checks=sum("occupied_lines_sha256" in v for i in index.values() for v in i.values()))
    print("signature creation time", when.isoformat())
    for r in results:
        if r["status"] == "range":
            lines = {index[r["crate"]][v].get("occupied_lines_sha256") for v in r["versions"]}
            kind = ("same lines" if len(lines) == 1 else "different lines") if None not in lines else "published scores"
            print(r["directory"], len(r["versions"]), "=>", ",".join(r["conditional"]), kind)
    print(json.dumps(metrics, sort_keys=True))
    return {"target_sha256": TARGET, "signature_time": when.isoformat(), "counts": metrics,
            "units": builds, "rows": results, "lock_sha256": sha(LOCK.read_bytes()),
            "registry_projection_sha256": sha(dump(index))}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--registry", type=Path, help="optional local Cargo registry directory")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    pin(MANIFEST, "5727b5bfb446eda067b60fd2020889e19fdc2b926335c9c6c4c4c95d055bffeb")
    pin(LOCK, "ec03b69f3a9fa861f2c3bc5167998262f25faf9cd33d68df111de1baa4484b48")
    table = json.loads(pin(TABLE / "table.json", "febb850d58114f141299e38a4aa0c7636fc816e1b18bbd3637f5585b358cf764"))
    need(table["target_sha256"] == TARGET, "table identity")
    print("RE-002 #11387", TARGET, "lock", sha(LOCK.read_bytes()))
    when = timestamp()
    pos = observations(table["rows"])
    data = HERE / "index-projection.json"
    if args.registry:
        key = "index.crates.io-1949cf8c6b5b557f"
        fresh = project(args.registry / "index" / key / ".cache", table["rows"], pos, args.registry / "cache" / key)
        if args.write:
            data.write_bytes(dump(fresh))
        need(data.read_bytes() == dump(fresh), "registry projection drift")
    index = json.loads(pin(data, INDEX_HASH))
    report = replay(table, index, when, pos)
    path = HERE / "comparison.json"
    if args.write:
        path.write_bytes(dump(report))
    need(path.read_bytes() == dump(report), "comparison drift")
    print("PASS comparison", sha(dump(report)))
    need(fits("^1.2.0", "1.2.0") and not fits("^1.2.0", "2.0.0") and
         not fits("^0.25.0", "0.26.0") and not fits("=1.0.229", "1.0.228"), "range controls")
    later = datetime.fromisoformat(index["mio"]["1.2.5"]["published"])
    test, _ = narrow(table["rows"], index, later)
    need("1.2.5" in test["mio"] and "1.2.6" not in test["mio"], "timestamp boundary")
    index["arrayvec"]["0.7.8"]["site_operations"] = ["add_length"]
    try:
        narrow(table["rows"], index, when)
    except ValueError as e:
        need(str(e) == "empty set: arrayvec", "wrong rejection")
    else:
        raise ValueError("ignored incompatible operation")
    print("PASS exact, caret, publication boundary, empty source intersection controls")


if __name__ == "__main__":
    main()
