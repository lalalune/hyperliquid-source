"""Read-only candidate check with RE-001's unmodified refresh policy."""
import copy
import importlib.util
import json
from pathlib import Path
from unittest.mock import patch

from proposal import HERE, PREFIX, rows

spec = importlib.util.spec_from_file_location("copy_registration", Path("tests/test_exact_copy_registration_115.py"))
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)
search = policy.search


def main():
    reg = rows()
    copy_row, original = reg["windows"]
    expected = {copy_row["id"]: copy_row}
    core = Path("research/byte-windows/dep-rust-core-02.json")
    previous, = [w for w in json.loads(core.read_bytes())["windows"] if w["id"] == original["id"]]
    if previous not in (original, original["prior_candidate"]):
        raise ValueError("changed core registration")
    shard = Path(search.SHARDS["strict"])
    live = json.loads(shard.read_bytes())
    active = {w["id"]: w for w in live["windows"] if w["id"] in expected}
    if len(active) != len(expected):
        raise ValueError("old copies moved")
    for name, item in active.items():
        if item not in (expected[name]["prior_candidate"], expected[name]):
            raise ValueError("changed prior "+name)

    class ShardView:
        def read_text(self):
            return json.dumps(dict(live, windows=[expected.get(w["id"], w) for w in live["windows"]]))

    class Overlay:
        def __truediv__(self, name):
            path = Path(name)
            if path == shard:
                return ShardView()
            if path.is_relative_to(PREFIX):
                return HERE/path.relative_to(PREFIX)
            return path

    case = policy.ExactCopyRegistration115()
    image, sources = search.Image(), search.Sources()
    with patch.object(search, "ROOT", Overlay()), patch.object(policy, "ROOT", Overlay()):
        for w in (copy_row, original):
            old = w["prior_candidate"]
            for name in ("id", "start", "end", "component", "dependency", "target", "target_body_sha256"):
                case.assertEqual(w[name], old[name])
            case.assertEqual(sources.body(w), image.read(w["start"], 748))
            case.assertEqual(sources.relocations(w), [])
            case.assertEqual(len(sources.relocations(old)), 31)
            case.assertEqual(len(sources.body(old)), 748)
        print("PASS", core, original["id"], "unaltered identity, archived source and complete replacement")
        refreshed = search.refreshed("strict")
        for w in expected.values():
            old = w["prior_candidate"]
            rel = old["evidence"]
            _, i, _ = old["relocations"]["pointer"]
            rec = json.loads(Path(rel).read_bytes())["records"][i]
            case.assertEqual(w, refreshed[w["start"]])
            case.check_refreshed(reg, w, rec, rel, i, sources, image)
            for key, value in (("component", "foundation"), ("start", w["start"]+1),
                               ("dependency", "vendored-crates"), ("evidence", rel)):
                bad = copy.deepcopy(w)
                bad[key] = value
                with case.assertRaises(AssertionError):
                    case.check_refreshed(reg, bad, rec, rel, i, sources, image)
            print("PASS", shard, w["id"], "strict index", i, "check_refreshed and four negative controls")
    print("PASS two in-place replacements, complete prior candidates and preserved owners. No writes.")


if __name__ == "__main__":
    main()
