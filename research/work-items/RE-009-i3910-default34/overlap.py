"""Read both data registries from the requested Git commits or current worktree."""
import json
from pathlib import Path
import subprocess
import sys


def check(ref):
    if ref == "work":
        ident = "working tree"

        def load(p):
            return json.loads(Path(p).read_bytes())
    else:
        ident = subprocess.check_output(["git", "rev-parse", "--verify", ref + "^{commit}"],
                                        text=True).strip()
        proc = subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

        def load(p):
            proc.stdin.write(f"{ident}:{p}\n".encode())
            proc.stdin.flush()
            _, mode, size = proc.stdout.readline().decode().split()
            if mode != "blob":
                raise ValueError(p)
            return json.loads(proc.stdout.read(int(size)+1))

    count, found = 0, []
    for root in ("research/byte-windows.json", "research/data-windows.json"):
        for p in [root] + load(root)["shards"]:
            for row in load(p).get("data_windows", []):
                if row["target"] != "node115":
                    continue
                count += 1
                a = row["address"]
                if a < 0x64875C0 and a+row["size"] > 0x6487598:
                    found.append([p, row["id"], hex(a), row["size"]])
    if ref != "work":
        proc.stdin.close()
        if proc.wait():
            raise RuntimeError("git cat-file")
    print(ref, ident, count, "overlaps", found, flush=True)
    return len(found)


if __name__ == "__main__":
    if not sys.argv[1:]:
        raise SystemExit("supply revisions or work")
    sys.exit(int(sum(check(r) for r in sys.argv[1:]) != 0))
