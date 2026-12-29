"""Verify the node fork survey against pinned Git trees, Dockerfile blobs and node #115."""
import argparse
import collections
import csv
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git_oid(kind, data):
    return hashlib.sha1(kind.encode() + b" " + str(len(data)).encode() + b"\0" + data).hexdigest()


def tree_payload(entries):
    def git_order(entry):
        mode, name, _ = entry
        return name.encode() + (b"/" if mode == "040000" else b"")
    ordered = sorted(entries, key=git_order)
    require(len({e[1] for e in entries}) == len(entries), "duplicate tree entry")
    return b"".join(mode.lstrip("0").encode() + b" " + name.encode() + b"\0" + bytes.fromhex(oid)
                    for mode, name, oid in ordered)


def read_pages(cache):
    refs = {}
    counts = []
    for index, page in enumerate(sorted((cache/"pages").glob("node-*.json"))):
        data = json.loads(page.read_text(encoding="utf-8"))["data"]["organization"]["repository"]
        conn = data["forks"]
        require(conn["totalCount"] == 183, "fork connection changed")
        counts.append(len(conn["nodes"]))
        require(conn["pageInfo"]["hasNextPage"] == (index < 2), "unexpected pagination")
        nodes = [data] + conn["nodes"] if index == 0 else conn["nodes"]
        for repo in nodes:
            ref = repo["defaultBranchRef"]
            name = repo["nameWithOwner"]
            require(name not in refs, "duplicate repository")
            refs[name] = [ref["name"], ref["target"]["oid"], ref["target"]["tree"]["oid"]]
    require(counts == [75, 75, 33] and len(refs) == 184, "incomplete node fork pagination")
    return refs


def import_snapshot(cache):
    refs = read_pages(cache)
    all_trees = {}
    for tree_id in {row[2] for row in refs.values()}:
        response = json.loads((cache/"trees"/(tree_id+".json")).read_text(encoding="utf-8"))
        require(response["sha"] == tree_id and response["truncated"] is False, "truncated/misnamed tree")
        contents = collections.defaultdict(list)
        subdirs = {"": tree_id}
        for entry in response["tree"]:
            parent, _, name = entry["path"].rpartition("/")
            contents[parent].append([entry["mode"], name, entry["sha"]])
            if entry["mode"] == "040000":
                subdirs[entry["path"]] = entry["sha"]
        for parent, oid in subdirs.items():
            entries = sorted(contents[parent])
            require(git_oid("tree", tree_payload(entries)) == oid, "recursive tree hash mismatch")
            if oid in all_trees:
                require(all_trees[oid] == entries, "inconsistent tree object")
            all_trees[oid] = entries
    return refs, all_trees


def classify_dockerfile(content):
    # Preserve hostnames and distribution artifact names without copying peer lists or shell configuration.
    text = content.decode()
    bases = re.findall(r"^\s*FROM\s+(\S+)", text, re.M|re.I)
    urls = set(re.findall(r"https?://[^\s'\"\\<>]+", text))
    official = {urlsplit(u).path.rstrip(";") for u in urls if urlsplit(u).hostname in
                {"binaries.hyperliquid.xyz", "binaries.hyperliquid-testnet.xyz"}}
    return {"base_images": bases, "url_hosts": sorted({urlsplit(u).hostname for u in urls}),
            "distribution_url_paths": sorted(official), "has_target_sha256": NODE_SHA in text.lower(),
            "image_digest_pins": sorted(set(re.findall(r"@sha256:[a-fA-F0-9]{64}", text))),
            "hex40_or_hex64_literals": sorted(set(re.findall(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40})\b", text))),
            "compiler_tokens": sorted(set(re.findall(r"(?<!\w)(?:rustc|cargo|gcc|g\+\+|llvm|clang|build-essential)(?!\w)", text, re.I)))}


def check_signature(signature):
    verdicts = {}
    with tempfile.TemporaryDirectory() as tmp:
        keyring = Path(tmp)/"keyring.gpg"
        subprocess.run(["gpg", "--homedir", tmp, "--batch", "--dearmor", "--output", str(keyring),
                        str(ROOT/"artifacts/keys/pub_key.asc")], check=True)
        for path in ("artifacts/node/115/hl-node", "artifacts/visor/captured/hl-visor"):
            artifact = ROOT/path
            verdicts[path] = {}
            for name, asc in (("capture", Path(str(artifact)+".asc")), ("fork", signature)):
                result = subprocess.run(["gpgv", "--keyring", str(keyring), "--status-fd", "1", str(asc), str(artifact)],
                                        capture_output=True, text=True)
                statuses = {line.split()[1] for line in result.stdout.splitlines() if line.startswith("[GNUPG:]")}
                verdict = "VALIDSIG" if result.returncode == 0 and "VALIDSIG" in statuses else "BADSIG"
                require(verdict in statuses, "signature check did not produce an authenticated verdict")
                verdicts[path][name] = verdict
    return verdicts


def observe(refs, trees, blobs):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(data).hexdigest() == NODE_SHA, "wrong node ELF")
    node_oid = git_oid("blob", data)
    for oid, entries in trees.items():
        require(git_oid("tree", tree_payload(entries)) == oid, "invalid frozen Git tree")
    root_owners = {}
    for name, (_, commit, tree) in sorted(refs.items(), key=lambda pair: (pair[0] != "hyperliquid-dex/node", pair[0])):
        root_owners.setdefault(tree, (name, commit))
    roots = sorted(root_owners)
    examples = {}
    docker_paths = collections.defaultdict(set)
    lead_paths = collections.defaultdict(set)
    found = collections.defaultdict(set)
    kinds = collections.Counter()
    for tree in roots:
        stack = [("", tree)]
        while stack:
            prefix, parent = stack.pop()
            for mode, name, oid in trees[parent]:
                path = prefix + name
                if mode == "040000":
                    stack.append((path+"/", oid))
                    continue
                if mode == "160000":
                    found["submodule"].add(path)
                if oid == node_oid:
                    found["target_blob"].add(path)
                if name in ("Cargo.toml", "Cargo.lock") or name.endswith(".rs") or any(
                        part in ("z_forks", "z_vendor") for part in PurePosixPath(path).parts):
                    found["rust_graph_or_source"].add(path)
                if name.lower() in ("hl-node", "hl-visor"):
                    found["named_node_or_visor"].add(path)
                if name.lower() == "dockerfile" or name.lower().startswith("dockerfile."):
                    docker_paths[oid].add(path)
                    owner, commit = root_owners[tree]
                    examples.setdefault(oid, {"repo": owner, "commit": commit, "path": path})
                    kinds[path] += 1
                if (path.startswith(".github/workflows/") or path.startswith("workflows/") or name in
                        {"hld", "hl-visor.asc", "package-lock.json", ".gitattributes"}):
                    lead_paths[path].add(oid)
                    owner, commit = root_owners[tree]
                    examples.setdefault(oid, {"repo": owner, "commit": commit, "path": path})
    inspected = {}
    for oid in sorted(docker_paths):
        content = (blobs/oid).read_bytes()
        require(git_oid("blob", content) == oid, "wrong Dockerfile bytes for "+oid)
        inspected[oid] = {"fetch_example": examples[oid], "paths": sorted(docker_paths[oid]), "sha256": hashlib.sha256(content).hexdigest(),
                          **classify_dockerfile(content)}
    other_blobs = {}
    for path, oids in sorted(lead_paths.items()):
        if path.endswith("package-lock.json") or path.endswith(".gitattributes"):
            continue
        for oid in sorted(oids):
            content = (blobs/oid).read_bytes()
            require(git_oid("blob", content) == oid, "incorrect distribution lead blob")
            text = content.decode()
            row = {"source": examples[oid], "size": len(content), "sha256": hashlib.sha256(content).hexdigest(),
                   "has_target_sha256": NODE_SHA in text.lower()}
            if path == "hl-visor.asc":
                row["signature_verdicts"] = check_signature(blobs/oid)
            elif path == "hld":
                row["shebang"] = text.splitlines()[0]
                row["docker_compose_command"] = "docker compose" in text
            else:
                row["registry_hosts"] = sorted(set(re.findall(r"\bghcr\.io\b|\bdocker\.io\b", text)))
                row["image_digest_pins"] = sorted(set(re.findall(r"@sha256:[a-fA-F0-9]{64}", text)))
                row["action_commits"] = sorted(set(re.findall(r"uses:\s*[^@\s]+@([a-fA-F0-9]{40})\b", text)))
                row["compiler_tokens"] = classify_dockerfile(content)["compiler_tokens"]
            other_blobs[oid] = row
    return {"target_sha256": NODE_SHA, "target_regular_blob_git_oid": node_oid,
            "repositories_including_upstream": len(refs), "distinct_root_trees": len(roots),
            "git_tree_objects_including_nested": len(trees), "dockerfile_path_counts_by_root_tree": dict(kinds),
            "directory_scan": {k: sorted(found[k]) for k in
                               ["target_blob", "named_node_or_visor", "rust_graph_or_source", "submodule"]},
            "other_lead_paths": {p: sorted(ids) for p, ids in sorted(lead_paths.items())},
            "dockerfiles": inspected, "distribution_leads": other_blobs}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True, help="frozen API cache with blobs/ and optionally pages/ and trees/")
    parser.add_argument("--import-snapshot", action="store_true", help="recreate tree and repository tables in this directory")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.import_snapshot:
        refs, trees = import_snapshot(args.cache)
        (HERE/"trees.json").write_text(json.dumps(trees, sort_keys=True, separators=(",", ":"))+"\n", encoding="utf-8")
        with (HERE/"repositories.tsv").open("w") as f:
            writer = csv.writer(f, delimiter="\t", lineterminator="\n")
            writer.writerow(["repository", "default_branch", "commit", "tree"])
            writer.writerows([name]+r for name, r in sorted(refs.items()))
    with (HERE/"repositories.tsv").open() as f:
        refs = {r["repository"]: [r["default_branch"], r["commit"], r["tree"]] for r in csv.DictReader(f, delimiter="\t")}
    trees = json.loads((HERE/"trees.json").read_text(encoding="utf-8"))
    report = observe(refs, trees, args.cache/"blobs")
    if args.check:
        require(report == json.loads((HERE/"findings.json").read_text(encoding="utf-8")), "fork survey differs")
        print("PASS 184 pinned repos, 104 complete Git root trees and 49 Dockerfile, workflow, hld and signature blobs")
    else:
        print(json.dumps(report, indent=2, sort_keys=True))
