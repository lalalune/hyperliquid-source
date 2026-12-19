"""Node #115 small-dependency versions against the reconstruction lockfiles, and licences of the #115 releases.

Run from the repository root:
  python3 research/work-items/RE-002-node115-small-deps-version-reconciliation/reconcile.py [--crates DIR] [--write]
--crates DIR names a directory holding the pinned .crate archives (licence part); without it only the version part runs.
"""
import hashlib
import io
import json
import re
import struct
import sys
import tarfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BINARY = ROOT / "artifacts/node/115/hl-node"
VERSIONS_TSV = ROOT / "research/work-items/RE-002-node115-data-objects/versions.tsv"
INTEGRATED = [
    "src/hl-node/Cargo.lock",
    "src/node115-db/rocksdb-checkpoint/Cargo.lock",
    "src/node115-risk-spot-keyed-refresh/Cargo.lock",
]
ZSTD_VERSION_NUMBER_VA = 0x620DD50
VENDOR_DIR = re.compile(rb"z_vendor/(socket2|secp256k1|secp256k1-sys|blst|rocksdb)(-[0-9]+\.[0-9]+\.[0-9]+)?/src/")
ROCKSDB_TAG = re.compile(rb"rocksdb_build_git_tag:v([0-9]+\.[0-9]+\.[0-9]+)")
JEMALLOC_VERSION = re.compile(rb"([0-9]+\.[0-9]+\.[0-9]+-[0-9]+-g[0-9a-f]{40})")

PINNED = [
    ("zstd-sys", "2.0.13+zstd.1.5.6", "38ff0f21cfee8f97d94cef41359e0c89aa6113028ab0291aa8ca0038995a95aa"),
    ("librocksdb-sys", "0.11.0+8.1.1", "d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e"),
    ("rocksdb", "0.21.0", "bb6f170a4041d50a0ce04b0d2e14916d6ca863ea2e422689a5b694395d299ffe"),
    ("tikv-jemalloc-sys", "0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7", "cd8aa5b2ab86a2cefa406d889139c162cbb230092f7d1d7cbc1716405d852a3b"),
    ("socket2", "0.4.10", "9f7916fc008ca5542385b89a3d3ce689953c143e9304a9bf8beec1de48994c0d"),
    ("socket2", "0.5.7", "ce305eb0b4296696835b71df73eb912e0f1ffd2556a501fcede6e0c50349191c"),
    ("secp256k1", "0.29.0", "0e0cc0f1cf93f4969faf3ea1c7d8a9faed25918d96affa959720823dfe86d4f3"),
    ("secp256k1", "0.30.0", "b50c5943d326858130af85e049f2661ba3c78b26589b8ab98e65e80ae44a1252"),
    ("secp256k1", "0.31.1", "2c3c81b43dc2d8877c216a3fccf76677ee1ebccd429566d3e67447290d0c42b2"),
    ("secp256k1-sys", "0.10.0", "1433bd67156263443f14d603720b082dd3121779323fce20cba2aa07b874bc1b"),
    ("secp256k1-sys", "0.11.0", "dcb913707158fadaf0d8702c2db0e857de66eb003ccfdda5924b5f5ac98efb38"),
    ("blst", "0.3.17", "c20659f9bbee16cbbd2f7393e40ab6309f5a98f76a2eb57a995ec508b72387fe"),
]
LICENCE_FILE = re.compile(r"(^|/)(LICEN[CS]E|COPYING|UNLICENSE)[^/]*$")


def va_to_offset(data, va):
    phoff = struct.unpack_from("Q", data, 0x20)[0]
    phentsize, phnum = struct.unpack_from("HH", data, 0x36)
    for i in range(phnum):
        p_type, _flags, off, vaddr, _paddr, filesz = struct.unpack_from("IIQQQQ", data, phoff + i * phentsize)
        if p_type == 1 and va - vaddr in range(filesz):
            return off + (va - vaddr)
    raise ValueError(hex(va))


def zstd_version(data):
    off = va_to_offset(data, ZSTD_VERSION_NUMBER_VA)
    body = data[off:off + 10]
    if body[:5] != bytes.fromhex("f30f1efab8") or body[9] != 0xC3:
        raise ValueError("ZSTD_versionNumber body changed: " + body.hex())
    n = struct.unpack_from("I", body, 5)[0]
    return {"va": hex(ZSTD_VERSION_NUMBER_VA), "bytes": body.hex(), "number": n,
            "version": "%d.%d.%d" % (n // 10000, n // 100 % 100, n % 100)}


def unversioned_fits():
    fits = {}
    for line in VERSIONS_TSV.read_text().splitlines()[1:]:
        cols = line.split("\t")
        if cols[0] in ("socket2", "secp256k1", "secp256k1-sys", "blst", "rocksdb"):
            fits[cols[0]] = {"positions": int(cols[1]), "versions_with_all": cols[2].split(), "others": cols[3]}
    return fits


def binary_facts():
    data = BINARY.read_bytes()
    dirs = {}
    for m in VENDOR_DIR.finditer(data):
        name = m.group(1).decode()
        ver = m.group(2).decode()[1:] if m.group(2) else ""
        dirs.setdefault(name, set()).add(ver)
    return {
        "binary_sha256": hashlib.sha256(data).hexdigest(),
        "zstd": zstd_version(data),
        "rocksdb_git_tag": sorted(set(m.group(1).decode() for m in ROCKSDB_TAG.finditer(data))),
        "jemalloc_version": sorted(set(m.group(1).decode() for m in JEMALLOC_VERSION.finditer(data))),
        "vendor_dirs": dict((k, sorted(v)) for k, v in sorted(dirs.items())),
        "unversioned_fits": unversioned_fits(),
    }


def node_versions(f):
    """Versions #115 links, per package, as the key compared with lockfiles."""
    dirs, fits = f["vendor_dirs"], f["unversioned_fits"]

    def rust(name):
        out, notes = set(), []
        for v in dirs.get(name, []):
            if v:
                out.add(v)
                continue
            cands = [c for c in fits[name]["versions_with_all"] if c not in dirs[name]]
            if len(cands) == 1:
                out.add(cands[0])
            else:
                notes.append("unversioned directory fits " + " ".join(cands))
        return sorted(out), notes

    rows = {}
    rows["zstd-sys"] = ([f["zstd"]["version"]], "bundled zstd C version (ZSTD_versionNumber immediate)", [])
    rows["librocksdb-sys"] = (f["rocksdb_git_tag"], "bundled RocksDB C++ version (rocksdb_build_git_tag)", [])
    rows["tikv-jemalloc-sys"] = (f["jemalloc_version"], "bundled jemalloc version string", [])
    for name in ("rocksdb", "blst", "socket2", "secp256k1", "secp256k1-sys"):
        vs, notes = rust(name)
        rows[name] = (vs, "z_vendor directory names, unversioned ones by versions.tsv", notes)
    return rows


def lock_key(name, version):
    if name == "zstd-sys":
        return version.split("+zstd.")[1] if "+zstd." in version else "?"
    if name in ("librocksdb-sys", "tikv-jemalloc-sys"):
        return version.split("+", 1)[1] if "+" in version else "?"
    return version


def lock_versions():
    every = {}
    for lock in sorted(ROOT.glob("src/**/Cargo.lock")):
        rel = lock.relative_to(ROOT).as_posix()
        try:
            pkgs = tomllib.loads(lock.read_text()).get("package", [])
        except (tomllib.TOMLDecodeError, UnicodeDecodeError):
            continue
        for p in pkgs:
            every.setdefault(p["name"], {}).setdefault(p["version"], []).append(rel)
    return every


def compare(f):
    locks = lock_versions()
    out = []
    for name, (node, basis, notes) in node_versions(f).items():
        allv = locks.get(name, {})
        integ = sorted(set(v for v, ls in allv.items() if any(l in INTEGRATED for l in ls)))
        integ_keys = sorted(set(lock_key(name, v) for v in integ))
        missing = [v for v in node if v not in integ_keys]
        extra = [k for k in integ_keys if k not in node]
        out.append({
            "package": name,
            "node115": node,
            "basis": basis,
            "notes": notes,
            "integrated_lock_versions": integ,
            "missing_from_integrated_locks": missing,
            "integrated_only": extra,
            "any_src_lock": dict((v, len(ls)) for v, ls in sorted(allv.items())),
            "status": "equal" if not missing and not extra else ("absent" if not integ else "differs"),
        })
    return out


def licences(cache):
    out = []
    for name, version, sha in PINNED:
        path = Path(cache) / (name + "-" + version + ".crate")
        raw = path.read_bytes()
        got = hashlib.sha256(raw).hexdigest()
        if got != sha:
            raise ValueError(path.name + ": " + got + " is not the pinned " + sha)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as t:
            names = t.getnames()
            manifest = tomllib.loads(t.extractfile(name + "-" + version + "/Cargo.toml").read().decode())
        rels = [n.split("/", 1)[1] for n in names if "/" in n]
        lic_files = sorted(r for r in rels if LICENCE_FILE.search(r) and r.count("/") in (0, 1, 2))
        out.append({"package": name, "version": version, "crate_sha256": sha,
                    "license": manifest["package"].get("license"), "license_files": lic_files})
    return out


def build(cache=None):
    f = binary_facts()
    res = {"target": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
           "integrated_locks": INTEGRATED, "binary": f, "versions": compare(f)}
    if cache:
        res["licences"] = licences(cache)
    return res


def verify(cache=None):
    """Binary-derived facts must equal results.json; lockfile fields are a snapshot and only reported when they drift."""
    stored = json.loads((HERE / "results.json").read_text())
    fresh = build(cache)
    if fresh["binary"]["binary_sha256"] != stored["target"]:
        raise AssertionError("binary is not node 115")
    if fresh["binary"] != stored["binary"]:
        raise AssertionError("binary facts differ from results.json")
    node_keys = ("package", "node115", "basis", "notes")
    if [[r[k] for k in node_keys] for r in fresh["versions"]] != [[r[k] for k in node_keys] for r in stored["versions"]]:
        raise AssertionError("node115 versions differ from results.json")
    if cache and fresh["licences"] != stored["licences"]:
        raise AssertionError("licences differ from results.json")
    stored["lock_drift"] = [r["package"] for r, s in zip(fresh["versions"], stored["versions"]) if r != s]
    return stored


def show(xs):
    return ",".join(xs) or "-"


def main(argv):
    cache = argv[argv.index("--crates") + 1] if "--crates" in argv else None
    res = build(cache)
    print("binary sha256", res["binary"]["binary_sha256"])
    print("ZSTD_versionNumber", res["binary"]["zstd"])
    for r in res["versions"]:
        print(r["package"].ljust(18), "node115=" + show(r["node115"]), "integrated=" + show(r["integrated_lock_versions"]),
              "status=" + r["status"], "missing=" + show(r["missing_from_integrated_locks"]), " ".join(r["notes"]))
    for r in res.get("licences", []):
        print(r["package"] + "-" + r["version"], "license=" + str(r["license"]), "files=" + show(r["license_files"]))
    if "--write" in argv:
        (HERE / "results.json").write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
