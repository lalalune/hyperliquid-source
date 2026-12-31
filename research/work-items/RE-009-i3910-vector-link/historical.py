"""Replay both archived #115 verifiers against an authenticated pre-placement view."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHARDS = {
    "storage-a-root-release.json": "aab4d89f9c96ecf405540e3b9b72f3343f03cdbdcb160f6153dc8cd3e7fc94ca",
    "storage-a-snapshot-vectors.json": "2a3699ea4f698d49d18435142785d34e16cbe7c5cced9a0d89ecd234ff105c51",
}
BASE = "0cfac3280773b1226e01e29557f5ae871152b49fab5e7520f419f16a4f530582"
ROOT_VERIFIER = "b17b54047cfeb3d1e6a010fc33e1e005b4c34b7bb74ef9f4b7995e571190b443"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def original(path):
    """Check active candidates and project exactly the archive's original shard."""
    document = json.loads(path.read_bytes())
    placed = (HERE / "placed.bin").read_bytes()
    relative = HERE.relative_to(ROOT).as_posix()
    old = []
    for row in document["windows"]:
        prior = row["prior_candidate"]
        for key in ("id", "start", "end", "component", "dependency", "label", "target", "target_body_sha256"):
            require(prior[key] == row[key], f"changed {key} for {row['id']}")
        source = row["source"]
        pos, size = source["offset"], source["length"]
        require(source["path"] == relative+"/placed.bin" and source["encoding"] == "binary"
                and row["evidence"] == relative+"/comparison.json" and "relocations" not in row
                and 0 <= pos <= len(placed)-size and size == row["end"]-row["start"]
                and digest(placed[pos:pos+size]) == source["body_sha256"] == row["target_body_sha256"],
                f"active candidate for {row['id']}")
        old.append(prior)
    result = document | {"windows": old}
    canonical = (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()
    require(digest(canonical) == SHARDS[path.name], "historical shard digest")
    return result


def main():
    directory = HERE.parent / "RE-009-i3910-a-root-release"
    script = directory / "verify_root.py"
    require(digest(script.read_bytes()) == ROOT_VERIFIER, "root verifier digest")
    records = json.loads((directory / "records.json").read_bytes())
    spec = importlib.util.spec_from_file_location("historical_root", script)
    root = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(root)
    vectors = root.v
    require(digest(root.BASE.read_bytes()) == records["inputs"]["verify.py"] == BASE,
            "linked vector verifier digest")
    print("Archived verifier hashes", ROOT_VERIFIER, BASE)
    # The earlier linked probe remains immutable. Replay its census, metadata,
    # and both shard constructors. capture.py separately verifies today's build.
    with tempfile.TemporaryDirectory() as scratch:
        for module in (vectors, root):
            original_shard = original(module.SHARD)
            module.SHARD = Path(scratch) / module.SHARD.name
            module.SHARD.write_text(json.dumps(original_shard, indent=2, sort_keys=True)+"\n")
            print("Reconstructed", module.SHARD.name, digest(module.SHARD.read_bytes()))
        sys.argv = [str(root.BASE)]
        vectors.main()
        target = vectors.Image(ROOT / "artifacts/node/115/hl-node", target=True)
        require(records["target_sha256"] == vectors.SHA, "target digest")
        corpus = bytes.fromhex((directory / "rebuilt.hex").read_text())
        for row in records["records"]:
            pc, off = row["start"], row["source_offset"]
            size = row["end"]-pc
            result = root.verify_row(target, row, corpus[off:off+size], target.read(".text", pc, size))
            require(result == row["comparison"], "root comparison")
        require(root.shard(records["records"]) == json.loads(root.SHARD.read_bytes()), "root shard")
        print("Both root drop comparisons and archived shard passed")


if __name__ == "__main__":
    main()

