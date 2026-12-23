"""Compare the six earlier proposed windows to independently landed registrations."""
import json
import subprocess
from families import HERE, SHA, Node, snapshot

REV = "f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c"

def read(path):
    return json.loads(subprocess.check_output(["git", "show", f"{REV}:{path}"]))

def run():
    node = Node()
    root = read("research/byte-windows.json")
    assert root["targets"]["node115"]["sha256"] == SHA
    candidates = json.loads((HERE / "candidates.json").read_bytes())
    pending = {r["start"]: r for r in candidates["windows"]}
    assert len(pending) == 6
    print("Registry", REV, "node #115", SHA)
    for name in ("dep-vendored-hyper-fork-call-drop", "dep-vendored-tokio-string-chan-drop", "dep-rust-alloc-02"):
        path = f"research/byte-windows/{name}.json"
        assert path in root["shards"]
        for w in read(path)["windows"]:
            a = w["start"]
            if a not in pending:
                continue
            proposal = pending.pop(a)
            assert w["target"] == "node115" and w["end"] == proposal["end"] == node.frames[a]["end"]
            result = snapshot(w, node.body(a))
            assert result["source_sha256"] == proposal["source"]["body_sha256"]
            assert result["fixed_equal"] == result["fixed"]
            print(hex(a), path, result["id"], result["dependency"], result["source_sha256"],
                  "equal raw", result["raw"], "equal fixed", result["fixed_equal"])
    assert not pending
    print("Six previously proposed windows already qualified. Zero additional registered bytes.")

if __name__ == "__main__":
    assert __debug__
    run()
