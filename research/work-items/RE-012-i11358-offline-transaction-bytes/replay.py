"""Check the actual dependency edges behind the #115 action decoder and RPC transport."""
from pathlib import Path
import json
import hashlib
import subprocess

root = Path(__file__).resolve().parents[3]
node = root / "artifacts/node/115/hl-node"
decoder = "node115-alt-trading-action-deserialize"
harness = "research/work-items/RE-010-alt-action-deserializers/harness"
action_bytes = "src/node115-l1-block-number-precompile/vendor/bytes-1.11.1"
transport_bytes = "src/net-utils/vendor/bytes-1.12.2"


def graph(path):
    command = ["cargo", "+1.95.0", "metadata", "--format-version", "1",
               "--offline", "--locked", "--manifest-path", path + "/Cargo.toml"]
    return json.loads(subprocess.check_output(command, cwd=root))


def require_edge(doc, parent, version, directory):
    edges = {n["id"]: n["deps"] for n in doc["resolve"]["nodes"]}
    packages = {p["id"]: p for p in doc["packages"]}
    owner, = [p for p in packages.values() if p["name"] == parent]
    edge, = [dep for dep in edges[owner["id"]] if dep["name"] == "bytes"]
    dependency = packages[edge["pkg"]]
    if (dependency["name"], dependency["version"], dependency["source"],
            Path(dependency["manifest_path"]).resolve()) != (
            "bytes", version, None, (root / directory / "Cargo.toml").resolve()):
        raise ValueError("unexpected bytes dependency for " + parent)


def main():
    if hashlib.sha256(node.read_bytes()).hexdigest() != (
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise ValueError("wrong target")
    for path in ("src/hl-node", "src/" + decoder, harness):
        doc = graph(path)
        require_edge(doc, decoder, "1.11.1", action_bytes)
        if path == "src/hl-node":
            require_edge(doc, "tokio", "1.12.2", transport_bytes)
        for version, directory in (("1.12.2", action_bytes), ("1.11.1", transport_bytes)):
            try:
                require_edge(doc, decoder, version, directory)
            except ValueError:
                continue
            raise AssertionError("wrong version or source accepted")
        print(path, "verified")


if __name__ == "__main__":
    main()
