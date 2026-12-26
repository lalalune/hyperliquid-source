"""Report byte-window registry entries lost between two commits (lossy-merge guard).

    python3 tools/registry_loss.py OLD NEW          e.g. 1aa5c00fc 2b3694743
    python3 tools/registry_loss.py --merge MERGE    compare each parent with the merge result
    python3 tools/registry_loss.py --merge MERGE --files   also list files the merge set back to the base

--files compares git blobs: a path counts as lost when one parent changed it since the merge
base (added, edited or deleted) and the merge result holds the base version again. Generated
catalogue outputs and the registry files themselves are skipped (the registry is checked by id).

Reads research/byte-windows.json, the optional independent
research/data-windows.json and every shard either index lists at each revision
with git show, so it works on any revision
present locally. Exit status 1 when ids are missing or window
records were changed back, 0 otherwise. Read-only.
"""
import argparse, json, subprocess, sys


def _exact_json_read_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('json read requires unique object keys')
        obj[key] = value
    return obj


def _exact_json_read_constant(name):
    raise ValueError('json read refuses non-finite constant %s' % name)


def _exact_json_read_float(text):
    value = float(text)
    if value != value or value in (float('inf'), float('-inf')):
        raise ValueError('json read refuses non-finite numbers')
    return value


def _exact_json_read_check(value):
    if type(value) is str:
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError('json read requires UTF-8 text') from None
    elif type(value) is dict:
        for key, item in value.items():
            _exact_json_read_check(key)
            _exact_json_read_check(item)
    elif type(value) is list:
        for item in value:
            _exact_json_read_check(item)
    return value


def _exact_json_read_text(text):
    if type(text) is bytes:
        text = text.decode('utf-8')
    if type(text) is not str:
        raise ValueError('json read requires exact str/bytes text')
    return text


def _exact_json_loads(text):
    return _exact_json_read_check(json.loads(
        _exact_json_read_text(text),
        object_pairs_hook=_exact_json_read_object,
        parse_constant=_exact_json_read_constant,
        parse_float=_exact_json_read_float))


def _exact_json_load(handle):
    return _exact_json_loads(handle.read())

from pathlib import PurePosixPath, PureWindowsPath

REG = "research/byte-windows.json"
DATA_REG = "research/data-windows.json"


def _fail(rev, path, problem):
    sys.exit(f"invalid registry at {rev}:{path}: {problem}")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def load(rev, path):
    r = subprocess.run(["git", "show", rev + ":" + path], capture_output=True)
    if r.returncode != 0:
        return None
    try:
        return _exact_json_read_check(json.loads(_exact_json_read_text(r.stdout), object_pairs_hook=_unique_object, parse_constant=_exact_json_read_constant, parse_float=_exact_json_read_float))
    except ValueError as error:
        _fail(rev, path, str(error))


def _registry(rev, path, value, windows_required=False, allow_shards=False):
    """One registry file judged by the reader contract (byte_progress).

    Schema-less legacy revisions stay readable (this guard compares old
    commits), but a recorded schema must be the reader's 1, and the
    windows/data_windows/shards members must have the shapes the reader
    requires -- a string "shards" must not iterate characters as paths
    and an object "windows" must not iterate its keys as rows.
    """
    if type(value) is not dict:
        _fail(rev, path, "registry is not an object")
    if "schema_version" in value and not (
            type(value["schema_version"]) is int and value["schema_version"] == 1):
        _fail(rev, path, "unknown schema_version")
    for member in ("windows", "data_windows"):
        if member in value and type(value[member]) is not list:
            _fail(rev, path, f"{member} is not a list")
    if windows_required and "windows" not in value:
        _fail(rev, path, "shard has no windows list")
    shards = value.get("shards", [])
    if shards and not allow_shards:
        # Only the index lists shards; a nested list was silently ignored,
        # leaving every window it named outside the loss guard.
        _fail(rev, path, "only the registry index may list shards")
    if type(shards) is not list or not all(type(x) is str for x in shards):
        _fail(rev, path, "shards is not a list of paths")
    seen = set()
    for shard in shards:
        parts = PurePosixPath(shard).parts
        # Identity is the normalized path, not the spelling:
        # "./research/byte-windows.json" names the index itself
        # and "research/./shard.json" duplicates
        # "research/shard.json", but the raw-spelling comparisons
        # let both through -- the aliased index was then read as
        # a shard and the duplicated shard's windows collided as
        # a misleading duplicate-id failure.
        normalized = PurePosixPath(shard).as_posix()
        if (not shard or normalized in (REG, DATA_REG) or ".." in parts
                or PurePosixPath(shard).is_absolute()
                or PureWindowsPath(shard).drive or PureWindowsPath(shard).anchor
                or "\\" in shard
                or any(ord(c) < 32 or ord(c) == 127 for c in shard)):
            _fail(rev, path, f"shard path escapes the repository: {shard!r}")
        if normalized.casefold() in seen:
            _fail(rev, path, f"duplicate shard: {shard}")
        seen.add(normalized.casefold())
    return value


def windows(rev):
    top = load(rev, REG)
    if top is None:
        sys.exit("no " + REG + " at " + rev)
    _registry(rev, REG, top, allow_shards=True)

    def add(out, records, path, data=False):
        for w in records:
            if type(w) is not dict or type(w.get("id")) is not str or not w["id"]:
                _fail(rev, path, "window record without a non-empty string id")
            if data:
                address, size = w.get("address"), w.get("size")
                if not (type(address) is int and type(size) is int
                        and address >= 0 and size > 0
                        and "start" not in w and "end" not in w):
                    _fail(rev, path, f"invalid data-window address/size: {w['id']}")
                w = {**w, "start": address, "end": address + size}
            # The guard itself must not lose rows: a repeated id (within a
            # file, or across index/shard/companion) used to overwrite the
            # earlier record silently, so a merge dropping one copy of a
            # duplicated id reported no loss.
            if w["id"] in out:
                _fail(rev, path, f"duplicate window id: {w['id']}")
            out[w["id"]] = w

    out = {}
    add(out, top.get("windows", []), REG)
    add(out, top.get("data_windows", []), REG, data=True)
    companion = load(rev, DATA_REG)
    if companion is not None:
        # The companion is an index in its own right: the live
        # data-windows.json lists hundreds of shards, and
        # byte_progress.load_registry expands them. Refusing its shard
        # list made this guard fail on every current revision, and
        # reading only its inline rows would leave every sharded
        # data window outside the loss check.
        _registry(rev, DATA_REG, companion, allow_shards=True)
        add(out, companion.get("windows", []), DATA_REG)
        add(out, companion.get("data_windows", []), DATA_REG, data=True)
    # One shard listed by both indexes (or under two spellings)
    # is one shard: reading it twice made its windows collide
    # with themselves as a duplicate-id failure, although the
    # union of both indexes is exactly its rows once.
    seen_shards = set()
    for index in (top, companion):
        if index is None:
            continue
        for shard in index.get("shards", []):
            normalized = PurePosixPath(shard).as_posix()
            if normalized.casefold() in seen_shards:
                continue
            seen_shards.add(normalized.casefold())
            data = load(rev, normalized)
            if data is None:
                sys.exit("listed shard missing at " + rev + ": " + shard)
            _registry(rev, shard, data, windows_required=True)
            add(out, data["windows"], shard)
            add(out, data.get("data_windows", []), shard, data=True)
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
# The registry skip covers the index files above and their shard
# directories only: a bare "research/byte-windows" prefix also hid
# sibling paths such as research/byte-windows-notes.md and
# research/byte-windows2/... from the file-loss report.
GENERATED_PREFIXES = ("research/catalogue/", "research/byte-windows/",
                      "research/data-windows/")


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
