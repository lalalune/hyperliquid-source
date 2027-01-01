"""Check the pinned SDK default-branch snapshot and its Cargo files against node #115."""
import argparse
import base64
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
UPSTREAM = "hyperliquid-dex/hyperliquid-rust-sdk"


def git_oid(kind, data):
    return hashlib.sha1(kind + b" " + str(len(data)).encode() + b"\0" + data).hexdigest()


def verified_tree(doc, expected):
    if doc["truncated"] or doc["sha"] != expected:
        raise ValueError(f"incomplete or incorrect tree {expected}")
    directories = {"": expected}
    children = defaultdict(list)
    seen = set()
    for entry in doc["tree"]:
        path = entry["path"]
        if path in seen:
            raise ValueError(f"duplicate tree path {path}")
        seen.add(path)
        parent, _, name = path.rpartition("/")
        is_tree = entry["type"] == "tree"
        if is_tree:
            directories[path] = entry["sha"]
        key = name.encode() + (b"/" if is_tree else b"")
        header = entry["mode"].lstrip("0").encode() + b" " + name.encode() + b"\0"
        children[parent].append((key, header + bytes.fromhex(entry["sha"])))
    if children.keys() - directories.keys():
        raise ValueError("tree contains an entry without a parent")
    for path, oid in directories.items():
        payload = b"".join(data for _, data in sorted(children[path]))
        if git_oid(b"tree", payload) != oid:
            raise ValueError(f"tree digest differs at {path or '/'}")
    return doc["tree"]


def verified_blob(data, expected):
    if git_oid(b"blob", data) != expected:
        raise ValueError(f"blob digest differs at {expected}")
    return tomllib.loads(data.decode())


def load_object(cache, repo, kind, oid, fetch):
    tree = kind == "trees"
    path = cache / kind / (oid + ".json" if tree else oid)
    if not path.exists() and fetch:
        response = subprocess.check_output(
            ["gh", "api", f"repos/{repo}/git/{kind}/{oid}" + ("?recursive=1" if tree else "")]
        )
        data = response if tree else base64.b64decode("".join(json.loads(response)["content"].split()), validate=True)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return path.read_bytes()


def snapshot_from_pages(pages):
    refs = {}
    sizes = []
    for index, page in enumerate(sorted(pages.glob("hyperliquid-rust-sdk-*.json"))):
        doc = json.loads(page.read_bytes())["data"]["organization"]["repository"]
        forks = doc["forks"]
        nodes = forks["nodes"]
        if (doc["nameWithOwner"] != UPSTREAM or forks["totalCount"] != 259
                or forks["pageInfo"]["hasNextPage"] != (index < 3)):
            raise ValueError("unexpected GitHub fork pagination")
        sizes.append(len(nodes))
        for row in [doc, *nodes]:
            ref = row["defaultBranchRef"]
            repo = row["nameWithOwner"]
            value = [ref["name"], ref["target"]["oid"], ref["target"]["tree"]["oid"]]
            if repo in refs and (repo != UPSTREAM or refs[repo] != value):
                raise ValueError(f"inconsistent or repeated ref {repo}")
            refs[repo] = value
    if len(refs) != 260 or sizes != [75, 75, 75, 34]:
        raise ValueError("incomplete default-ref receipt")
    return {"upstream": UPSTREAM, "forks_per_page": sizes,
            "columns": ["default_branch", "commit_oid", "root_tree_oid"], "refs": refs}


def read_target():
    inventory = json.loads((HERE.parents[1] / "RE-002-node115-vendor-inventory/inventory.json").read_bytes())
    data = (ROOT / inventory["target"]["path"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != TARGET:
        raise ValueError("target binary digest differs")
    for prefix, rows in [("z_vendor", inventory["vendored"]), ("z_forks", inventory["forks"])]:
        for row in rows:
            if f'{prefix}/{row["directory"]}/'.encode() not in data:
                raise ValueError(f'target path missing {row["directory"]}')
    return inventory["vendored"], sorted(row["directory"] for row in inventory["forks"])


def manifest_record(manifest, forks):
    package = manifest["package"]
    names = set()
    locators = []
    scopes = [manifest, *manifest.get("target", {}).values(), manifest.get("workspace", {})]
    for scope in scopes:
        for key in ("dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies", "build_dependencies"):
            for alias, spec in scope.get(key, {}).items():
                spec = spec if isinstance(spec, dict) else {}
                name = spec.get("package", alias)
                names.add(name)
                for locator in ("path", "git", "registry", "registry-index"):
                    if locator in spec:
                        locators.append([name, locator, spec[locator]])
    return {"package": [package["name"], package["version"]], "repository": package.get("repository"),
            "workspace": "workspace" in manifest, "patch": "patch" in manifest,
            "replace": "replace" in manifest, "dependency_locators": sorted(locators),
            "fork_directory_dependency_names": sorted(names.intersection(forks)),
            "declared_dependency_names": sorted(names),
            "declared_binaries": sorted(row["name"] for row in manifest.get("bin", []))}


def lock_record(lock, vendor, forks):
    rows = lock["package"]
    versions = defaultdict(set)
    for row in rows:
        versions[row["name"]].add(row["version"])
    path_versions = {}
    for entry in vendor:
        if entry["version_in_path"] is not None:
            candidates = sorted(versions.get(entry["crate"], ()))
            path_versions[entry["directory"]] = {
                "lock_versions": candidates, "match": entry["version_in_path"] in candidates}
    shared = sorted(versions.keys() & {entry["crate"] for entry in vendor})
    return {"package_rows": len(rows), "distinct_names": len(versions),
            "source_counts": dict(Counter(row.get("source", "(no source)") for row in rows)),
            "source_less_packages": sorted([row["name"], row["version"]] for row in rows if "source" not in row),
            "matched_vendor_names": shared, "versioned_directories": path_versions,
            "matched_versioned_directories": sum(item["match"] for item in path_versions.values()),
            "fork_directory_package_names": sorted(versions.keys() & set(forks))}


def rejected(function, *args):
    try:
        function(*args)
    except ValueError:
        return True
    raise ValueError("corruption control passed verification")


def compare(cache, snapshot, fetch):
    vendor, forks = read_target()
    roots, manifests, locks = {}, {}, {}
    counters = Counter()
    stale = {}
    lock_freq = Counter()
    all_refs = snapshot["refs"]
    upstream_tree = all_refs[UPSTREAM][2]
    for repo, (_, _, root) in sorted(all_refs.items()):
        if root not in roots:
            raw = load_object(cache, repo, "trees", root, fetch)
            doc = json.loads(raw)
            entries = verified_tree(doc, root)
            cargos = [e for e in entries if e["path"].split("/")[-1] in ("Cargo.toml", "Cargo.lock")]
            cargo_paths = sorted(e["path"] for e in cargos)
            if cargo_paths not in (["Cargo.toml"], ["Cargo.lock", "Cargo.toml"]):
                raise ValueError(f"unexpected Cargo paths in tree {root}: {cargo_paths}")
            roots[root] = {"cargo": {entry["path"]: entry["sha"] for entry in cargos},
                           "vendor_or_fork_paths": sorted(e["path"] for e in entries
                               if {"z_vendor", "z_forks"}.intersection(e["path"].split("/"))),
                           "gitlinks": sorted(e["path"] for e in entries if e["mode"] == "160000")}
            for entry in cargos:
                name, sha = entry["path"], entry["sha"]
                if entry["type"] != "blob" or entry["mode"] not in ("100644", "100755"):
                    raise ValueError(f"unexpected Cargo object {entry}")
                records = locks if name == "Cargo.lock" else manifests
                if sha not in records:
                    data = load_object(cache, repo, "blobs", sha, fetch)
                    parsed = verified_blob(data, sha)
                    result = lock_record(parsed, vendor, forks) if name == "Cargo.lock" else manifest_record(parsed, forks)
                    result["sha256"] = hashlib.sha256(data).hexdigest()
                    records[sha] = result
            if root == upstream_tree:
                bad_tree = {**doc, "tree": [e for e in entries if e["path"] != "Cargo.toml"]}
                sha = roots[root]["cargo"]["Cargo.toml"]
                data = load_object(cache, repo, "blobs", sha, fetch)
                controls = {"omitted_upstream_manifest_rejected": rejected(verified_tree, bad_tree, root),
                            "modified_upstream_manifest_rejected": rejected(verified_blob, data + b" ", sha)}
        if repo == UPSTREAM:
            continue
        cargo = roots[root]["cargo"]
        if "Cargo.lock" in cargo:
            lock_sha = cargo["Cargo.lock"]
            lock_freq[lock_sha] += 1
            pkg = manifests[cargo["Cargo.toml"]]["package"]
            if pkg not in locks[lock_sha]["source_less_packages"]:
                stale[repo] = {"manifest_package": pkg, "lock_packages": locks[lock_sha]["source_less_packages"]}
        counters["forks_with_lock"] += int("Cargo.lock" in cargo)
        counters["forks_without_lock"] += int("Cargo.lock" not in cargo)
    fork_refs = [ref for name, ref in all_refs.items() if name != UPSTREAM]
    return {"target_sha256": TARGET, "target_vendor_names": len({row["crate"] for row in vendor}),
            "target_versioned_directories": sum(row["version_in_path"] is not None for row in vendor),
            "target_fork_directories": forks, "controls": controls,
            "counts": {"forks": len(fork_refs), "distinct_fork_commits": len({r[1] for r in fork_refs}),
                       "distinct_fork_trees": len({r[2] for r in fork_refs}),
                       "distinct_manifests": len(manifests), "distinct_locks": len(locks), **counters},
            "forks_per_lock": dict(lock_freq), "fork_manifest_lock_root_mismatches": stale,
            "trees": roots, "manifests": manifests, "locks": locks}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=ROOT / "work/dep-pr-review/public-forks")
    parser.add_argument("--fetch", action="store_true", help="retrieve missing pinned Git objects using gh api")
    parser.add_argument("--snapshot-from-pages", action="store_true", help="emit refs from the four cached GraphQL pages")
    args = parser.parse_args()
    if args.snapshot_from_pages:
        output = snapshot_from_pages(args.cache / "pages")
    else:
        snapshot = json.loads((HERE / "default-refs.json").read_bytes())
        output = compare(args.cache, snapshot, args.fetch)
    print(json.dumps(output, sort_keys=True, indent=2))
