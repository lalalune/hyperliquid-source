"""Compare the checksum-pinned public SDK release lock with node #115 path evidence."""
import hashlib
import json
from pathlib import Path
import sys
import tarfile
import tomllib

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ARCHIVE = "6e98c1caa302f8365034565d962f142940303c66a63b4ff3db1126314ddfa678"
VCS = "67ee7fcb114e69f746b1efe737414e50bf261ab7"


def compare(archive):
    if hashlib.sha256(archive.read_bytes()).hexdigest() != ARCHIVE:
        raise ValueError("SDK archive digest differs")
    with tarfile.open(archive) as tar:
        def member(name):
            return tar.extractfile(f"hyperliquid_rust_sdk-0.6.0/{name}").read()
        lock = member("Cargo.lock")
        manifest = tomllib.loads(member("Cargo.toml.orig").decode())
        revision = json.loads(member(".cargo_vcs_info.json"))["git"]
    if revision != {"sha1": VCS}:
        raise ValueError("unexpected SDK source revision")
    packages = tomllib.loads(lock.decode())["package"]
    versions = {}
    for pkg in packages:
        versions.setdefault(pkg["name"], set()).add(pkg["version"])
    inv = json.loads((PACKET.parent / "RE-002-node115-vendor-inventory/inventory.json").read_bytes())
    target = (ROOT / inv["target"]["path"]).read_bytes()
    target_digest = hashlib.sha256(target).hexdigest()
    if target_digest != inv["target"]["sha256"] or target_digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
        raise ValueError("node digest differs")
    path_names = set()
    versioned = []
    for row in inv["vendored"]:
        needle = f'z_vendor/{row["directory"]}/'.encode()
        if needle not in target:
            raise ValueError(f"missing target path {needle!r}")
        path_names.add(row["crate"])
        if row["version_in_path"] is not None:
            candidates = sorted(versions.get(row["crate"], ()))
            versioned.append({"directory": row["directory"], "sdk_versions": candidates,
                              "matched_version": row["version_in_path"] in candidates})
    forks = sorted(row["directory"] for row in inv["forks"])
    for fork in forks:
        if f"z_forks/{fork}/".encode() not in target:
            raise ValueError(f"missing target fork path {fork}")
    return {"target_sha256": target_digest, "sdk_sha256": ARCHIVE, "sdk_commit": VCS,
            "sdk_lock_sha256": hashlib.sha256(lock).hexdigest(),
            "sdk_lock_rows": len(packages), "sdk_package_names": len(versions),
            "sdk_direct_dependencies": sorted(manifest["dependencies"]),
            "target_vendor_names": len(path_names), "shared_vendor_names": sorted(path_names & versions.keys()),
            "versioned_target_paths": versioned, "target_fork_directories": forks,
            "sdk_lock_rows_named_like_forks": [p for p in packages if p["name"] in forks]}


if __name__ == "__main__":
    print(json.dumps(compare(Path(sys.argv[1])), indent=2, sort_keys=True))
