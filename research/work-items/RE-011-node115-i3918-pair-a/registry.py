"""Optional freshness check of the two local commits, one registry shard at a time."""
import json
import os
import subprocess

if not __debug__:
    raise SystemExit("Run without -O")
os.environ["GIT_NO_LAZY_FETCH"] = "1"
for rev in ("c46f43fc0e5afb0a7209083e0039c82aabd73194", "f43d954ab3a8ef2b46ae7274ebef8d4aa866a83e"):
    with subprocess.Popen(["git", "cat-file", "--batch"], stdin=-1, stdout=-1) as proc:
        def read(path):
            proc.stdin.write(f"{rev}:{path}\n".encode())
            proc.stdin.flush()
            _, kind, n = proc.stdout.readline().split()
            assert kind == b"blob"
            data = proc.stdout.read(int(n))
            assert proc.stdout.read(1) == b"\n"
            return json.loads(data)

        root = read("research/byte-windows.json")
        assert root["targets"]["node115"]["sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
        aligned, mismatch, precompile = set(), set(), []
        for path in [None] + root["shards"]:
            for w in (read(path) if path else root)["windows"]:
                if w["target"] != "node115":
                    continue
                a, b = w["start"], w["end"]
                assert b <= 0x46dc450 or a >= 0x46dc4cf, w["id"]
                if a == 0x38e3cf0:
                    precompile.append(w["source"]["body_sha256"])
                if w["component"] == "evm" and not w.get("dependency"):
                    if w.get("comparison_mode") == "extent-mismatch":
                        mismatch.add(hex(a))
                    else:
                        aligned.add((a, b))
        assert precompile == ["d0caebe943ef39f09fef88e5245cd7a60d49836d422e723b8a998e5ba3572ab9"]
        assert mismatch == {"0x3d49a60", "0x3d48af0", "0x3d49270"}
        print(rev, len(root["shards"]), "shards, unique aligned evm =", len(aligned),
              "extent mismatches =", sorted(mismatch), "gate overlaps = 0, precompile source verified")
    assert proc.returncode == 0
