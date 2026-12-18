"""Recheck the 15 handler destructor FDEs in the bounded #3922 dispatch census. MIT."""
import json
from pathlib import Path
import runpy

from cancel import BIN, DOC, ROOT, byte_progress, digest, registry, require, rpc


def main():
    census = runpy.run_path("research/work-items/RE-011-i3922-log-cancellation/verify.py")["census"]
    read, frames, ptr, routes = rpc.target()
    tables = census(read, frames, ptr, routes)["handler_tables"]
    windows = [w for w in registry.load()["windows"] if w["target"] == "node115"]
    seen = set()
    total = raw = outside = fields = 0
    print("RE-011 #3922 node #115", rpc.SHA)
    print("method start end bytes raw non-relocation fields source-sha256")
    for method, trail in sorted(tables.items()):
        a = trail["drop"]
        end = frames[a]["end"]
        code = read(a, end-a)
        if a == ROOT:
            row = json.loads(DOC.read_bytes())["records"][0]
            body = BIN.read_bytes()[:end-a]
            require(method == "eth_call" and (row["start"], row["end"]) == (a, end) and
                    digest(body) == row["source_body_sha256"] and digest(code) == row["target_body_sha256"],
                    "eth_call")
            rel = row["relocations"]
        else:
            w, = [w for w in windows if w["start"] < end and a < w["end"]]
            src = w["source"]
            require((w["start"], w["end"], src["encoding"]) == (a, end, "binary"), "FDE")
            body = Path(src["path"]).read_bytes()[src["offset"]:src["offset"]+end-a]
            require(digest(body) == src["body_sha256"] and digest(code) == w["target_body_sha256"], "hash")
            ref = w["relocations"]
            rel = json.loads(Path(ref["path"]).read_bytes())
            for key in ref["pointer"]:
                rel = rel[key]
        stats = byte_progress.compare(body, code, rel)
        require(stats["relocation_qualified"] and body not in seen, "mismatch or twin")
        seen.add(body)
        total += len(body)
        raw += stats["raw_equal_bytes"]
        outside += stats["equal_non_relocation_bytes"]
        fields += len(rel)
        print(method, hex(a), hex(end), len(body), stats["raw_equal_bytes"],
              stats["equal_non_relocation_bytes"], len(rel), digest(body))
    print("distinct bodies, bytes, raw, non-relocation, fields", len(seen), total, raw, outside, fields)


if __name__ == "__main__":
    main()
