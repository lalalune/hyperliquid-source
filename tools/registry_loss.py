"""Report byte-window registry entries lost between two commits (lossy-merge guard).

    python3 tools/registry_loss.py OLD NEW          e.g. 1aa5c00fc 2b3694743
    python3 tools/registry_loss.py --merge MERGE    compare each parent with the merge result

Reads research/byte-windows.json and every listed shard at each revision with git show,
so it works on any revision present locally. Exit status 1 when ids are missing or window
records were changed back, 0 otherwise. Read-only.
"""
import argparse, json, subprocess, sys

REG = "research/byte-windows.json"


def load(rev, path):
    r = subprocess.run(["git", "show", rev + ":" + path], capture_output=True)
    return json.loads(r.stdout) if r.returncode == 0 else None


def windows(rev):
    top = load(rev, REG)
    if top is None:
        sys.exit("no " + REG + " at " + rev)
    out = {w["id"]: w for w in top.get("windows", [])}
    for shard in top.get("shards", []):
        data = load(rev, shard)
        if data is None:
            sys.exit("listed shard missing at " + rev + ": " + shard)
        for w in data["windows"]:
            out[w["id"]] = w
    return out


def compare(old, new):
    missing = sorted(i for i in old if i not in new)
    changed = sorted(i for i in old if i in new and old[i] != new[i])
    return missing, changed


def merge_loss(base, parents, merged):
    """Ids one parent has that the merge dropped although no parent removed them since the base,
    and windows one parent edited (relative to the base) that the merge set back to the base value."""
    lost, reverted = set(), set()
    for i, pw in enumerate(parents):
        others = [q for j, q in enumerate(parents) if j != i]
        for wid, w in pw.items():
            removed_elsewhere = wid in base and any(wid not in q for q in others)
            if wid not in merged and not removed_elsewhere:
                lost.add(wid)
            if wid in base and w != base[wid] and merged.get(wid) == base[wid]:
                reverted.add(wid)
    return sorted(lost), sorted(reverted)


def report(label, old, new):
    missing, changed = compare(old, new)
    print(f"{label}: {len(old)} -> {len(new)} windows; missing {len(missing)}; changed {len(changed)}")
    for i in missing[:20]:
        print("  missing", i)
    return missing


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("revs", nargs="*")
    ap.add_argument("--merge")
    a = ap.parse_args()
    bad = False
    if a.merge:
        parents = subprocess.run(["git", "log", "-1", "--format=%P", a.merge], capture_output=True,
                                 text=True, check=True).stdout.split()
        base = subprocess.run(["git", "merge-base", *parents], capture_output=True, text=True,
                              check=True).stdout.split()[0]
        lost, reverted = merge_loss(windows(base), [windows(p) for p in parents], windows(a.merge))
        print(f"merge {a.merge[:10]} (base {base[:10]}): lost ids {len(lost)}; edits reverted to base {len(reverted)}")
        for i in lost[:20]:
            print("  lost", i)
        bad = bool(lost or reverted)
    elif len(a.revs) == 2:
        bad = bool(report(a.revs[0] + " -> " + a.revs[1], windows(a.revs[0]), windows(a.revs[1])))
    else:
        ap.error("give OLD NEW or --merge MERGE")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
