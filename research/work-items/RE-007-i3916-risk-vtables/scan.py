"""RE-007 #3916: list the .data.rel.ro vtables that only registered risk code windows of node #115 refer to and that no
other data window covers (this packet own shard excepted). Writes candidates.tsv for vtables.py.

  python3 scan.py           recompute and compare with candidates.tsv
  python3 scan.py --write   rewrite candidates.tsv
The capture is read as data and never run.
"""
import bisect, collections, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OWN = "research/data-windows/fp-risk-vtables.json"
sys.path.insert(0, str(HERE.parent / "RE-001-node115-fde-component-ownership"))
sys.path.insert(0, str(ROOT / "tools"))
import ownership  # noqa: E402
import byte_progress  # noqa: E402


def data_windows():
    reg = json.loads((ROOT / "research/data-windows.json").read_text(encoding="utf-8"))
    out = [(w["address"], w["address"] + w["size"]) for w in reg["data_windows"]]
    for shard in reg["shards"]:
        if shard != OWN:
            out += [(w["address"], w["address"] + w["size"]) for w in json.loads((ROOT / shard).read_text(encoding="utf-8")).get("data_windows", [])]
    return sorted(out)


def main():
    image, _, rows = ownership.graph(4)
    refs = collections.defaultdict(set)
    for start, _, _, data_refs, _ in rows:
        for a in data_refs:
            refs[a].add(start)
    code = {}
    for w in byte_progress.load_registry(ROOT)["windows"]:
        if w.get("target") == "node115":
            code.setdefault(w["start"], "dependency" if w.get("dependency") else w["component"])
    held = data_windows()
    starts = [a for a, _ in held]
    base, _, size = image.sections[".data.rel.ro"]
    lines = ["address\tdrop\tmethod\tsize\talign\treaders"]
    for a in sorted(refs):
        if not base <= a < base + size or {code.get(f) for f in refs[a]} != {"risk"}:
            continue
        i = bisect.bisect_right(starts, a + 31) - 1
        if i >= 0 and a < held[i][1]:
            continue
        drop, sz, align, method = struct.unpack_from("<4Q", image.data, image.offset(a))
        if a + 24 not in image.relative or a + 8 in image.relative or a + 16 in image.relative:
            continue
        if drop and a not in image.relative:
            continue
        drop_fn = image.relative.get(a, 0)
        lines.append("%#x\t%s\t%#x\t%d\t%d\t%s" % (a, hex(drop_fn) if drop_fn else "0", image.relative[a + 24], sz, align,
                                                   ",".join(hex(f) for f in sorted(refs[a]))))
    text = "\n".join(lines) + "\n"
    if "--write" in sys.argv:
        (HERE / "candidates.tsv").write_text(text, encoding="utf-8")
    print(text, end="")
    print(len(lines) - 1, "vtables read only by risk code windows and not covered by another data window")
    if (HERE / "candidates.tsv").read_text(encoding="utf-8") != text:
        raise SystemExit("candidates.tsv differs from the recomputation")


if __name__ == "__main__":
    main()
