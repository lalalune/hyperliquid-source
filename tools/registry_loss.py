"""Report byte-window registry entries lost between two commits (lossy-merge guard).

    python3 tools/registry_loss.py OLD NEW          e.g. 1aa5c00fc 2b3694743
    python3 tools/registry_loss.py --merge MERGE    compare each parent with the merge result
    python3 tools/registry_loss.py --merge MERGE --files   also list files the merge set back to the base

--files compares git blobs: a path counts as lost when one parent changed it since the merge
base (added, edited or deleted) and the merge result holds the base version again. Generated
catalogue outputs and the registry files themselves are skipped (the registry is checked by id).

Reads research/byte-windows.json, every listed shard and the optional independent
research/data-windows.json at each revision with git show, so it works on any revision
present locally. Exit status 1 when ids are missing or window
records were changed back, 0 otherwise. Read-only.
"""
import argparse, json, subprocess, sys

REG = "research/byte-windows.json"
DATA_REG = "research/data-windows.json"


def load(rev, path):
    r = subprocess.run(["git", "show", rev + ":" + path], capture_output=True)
    return json.loads(r.stdout) if r.returncode == 0 else None


def windows(rev):
    top = load(rev, REG)
    if top is None:
        sys.exit("no " + REG + " at " + rev)

    def add(out, records, data=False):
        for w in records:
            if data:
                w = {**w, "start": w["address"], "end": w["address"] + w["size"]}
            out[w["id"]] = w

    out = {}
    add(out, top.get("windows", []))
    add(out, top.get("data_windows", []), data=True)
    companion = load(rev, DATA_REG)
    if companion is not None:
        add(out, companion.get("data_windows", []), data=True)
    for shard in top.get("shards", []):
        data = load(rev, shard)
        if data is None:
            sys.exit("listed shard missing at " + rev + ": " + shard)
        add(out, data["windows"])
        add(out, data.get("data_windows", []), data=True)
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


GENERATED = ("README.md", "docs/PROGRESS.md", "docs/COMPONENTS.md", "docs/assets/research-progress.svg",
             REG, DATA_REG)
# The registry skip covers the index file above and its shard
# directory only: a bare "research/byte-windows" prefix also hid
# sibling paths such as research/byte-windows-notes.md and
# research/byte-windows2/... from the file-loss report.
GENERATED_PREFIXES = ("research/catalogue/", "research/byte-windows/")


def file_loss(base, parents, merged):
    """Paths a parent changed since the base (blob maps: path -> blob id) that the merge set back."""
    lost = set()
    for pf in parents:
        for path in set(pf) | set(base):
            if path in GENERATED or path.startswith(GENERATED_PREFIXES):
                continue
            if pf.get(path) != base.get(path) and merged.get(path) == base.get(path):
                lost.add(path)
    return sorted(lost)


def blobs(rev):
    out = subprocess.run(["git", "ls-tree", "-r", "-z", rev], capture_output=True, check=True).stdout
    res = {}
    for rec in out.split(bytes(1)):
        if rec:
            meta, path = rec.split(b"\t", 1)
            res[path.decode()] = meta.split()[2].decode()
    return res


def superseded(lost, parents, merged):
    """Split lost ids into those whose exact extent the merge holds under another id (a
    duplicate-extent resolution, one candidate per interval) and the rest (real losses)."""
    held = {(w.get("target"), w.get("start"), w.get("end")) for w in merged.values()}
    sup, real = [], []
    for wid in lost:
        w = next(p[wid] for p in parents if wid in p)
        (sup if (w.get("target"), w.get("start"), w.get("end")) in held else real).append(wid)
    return sup, real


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
    ap.add_argument("--files", action="store_true", help="with --merge: also check every file by blob")
    a = ap.parse_args()
    bad = False
    if a.merge:
        parents = subprocess.run(["git", "log", "-1", "--format=%P", a.merge], capture_output=True,
                                 text=True, check=True).stdout.split()
        base = subprocess.run(["git", "merge-base", *parents], capture_output=True, text=True,
                              check=True).stdout.split()[0]
        pw, merged = [windows(p) for p in parents], windows(a.merge)
        lost, reverted = merge_loss(windows(base), pw, merged)
        sup, real = superseded(lost, pw, merged)
        print(f"merge {a.merge[:10]} (base {base[:10]}): lost ids {len(real)}; superseded by a same-extent id "
              f"{len(sup)}; edits reverted to base {len(reverted)}")
        for i in real[:20]:
            print("  lost", i)
        bad = bool(real or reverted)
        if a.files:
            fl = file_loss(blobs(base), [blobs(p) for p in parents], blobs(a.merge))
            print(f"merge {a.merge[:10]}: files set back to base {len(fl)}")
            for path in fl[:40]:
                print("  file", path)
            bad = bad or bool(fl)
    elif len(a.revs) == 2:
        bad = bool(report(a.revs[0] + " -> " + a.revs[1], windows(a.revs[0]), windows(a.revs[1])))
    else:
        ap.error("give OLD NEW or --merge MERGE")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
