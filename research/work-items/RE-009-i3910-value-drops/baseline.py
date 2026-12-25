"""Read the original registrations only after predicting every placement."""
from collections import Counter
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACKET = Path("research/work-items")/HERE.name
REGISTRIES = [Path("research/byte-windows.json"), Path("research/byte-windows/exact-copies.json"),
              Path("research/byte-windows/exact-copies-differing-callees.json")]


def require(test, reason):
    if not test:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


@lru_cache(None)
def document(path):
    return json.loads(Path(path).read_bytes())


@lru_cache(None)
def blob(path, encoding):
    b = Path(path).read_bytes()
    if encoding == "hex":
        return bytes.fromhex(b.decode())
    require(encoding == "binary", "prior source encoding")
    return b


def original(w):
    if w["evidence"] == str(PACKET/"comparison.json"):
        prior = w["prior_candidate"]
        for key in ("id", "start", "end", "target", "component", "dependency", "target_body_sha256"):
            require(prior[key] == w[key], "identity changed")
        return prior
    return w


def registrations():
    wanted = {r["start"] for r in document(HERE/"comparison.json")["records"]}
    rows = {}
    for registry in REGISTRIES:
        for w in document(registry)["windows"]:
            if w["start"] in wanted:
                require(w["start"] not in rows, "duplicate interval")
                rows[w["start"]] = original(w)
    require(rows.keys() == wanted and len(rows) == 43, "missing original interval")
    return rows


def compare():
    placed = (HERE/"placed.bin").read_bytes()
    objects = document(HERE/"objects.json")
    earlier = registrations()
    counts = Counter()
    for r in document(HERE/"comparison.json")["records"]:
        a, n, p = r["start"], r["size"], r["source_offset"]
        w = earlier[a]
        require(w["target"] == "node115" and w["component"] == "storage" and w["end"] == a+n
                and w["dependency"] == ("rust-alloc" if n == 427 else "rust-core"), "owner or extent")
        source = w["source"]
        b = blob(source["path"], source["encoding"])
        s = source["offset"]
        candidate = b[s:s+n]
        target = placed[p:p+n]
        require(source.get("length", n) == len(candidate) == len(target) == n
                and digest(candidate) == source["body_sha256"]
                and w["target_body_sha256"] == digest(target) == r["target_sha256"], "hash or size")
        source_ref = w["relocations"]
        old = document(source_ref["path"])
        for tag in source_ref["pointer"]:
            old = old[tag]
        obj = objects[str(n)]
        fields = {(x[0], x[2], x[3]) for x in obj["fields"]}
        previous = {(x["offset"], x["kind"], x["addend"]) for x in old}
        require(len(previous) == len(old) and previous <= fields, "prior field set")
        clear = bytearray(candidate)
        for off, _, _ in fields:
            clear[off:off+4] = bytes(4)
        require(clear == bytes.fromhex(obj["body"]), "non-field bytes differ from compiler")
        blocked = {off+i for off, _, _ in previous for i in range(4)}
        require(all(x == y or i in blocked for i, (x, y) in enumerate(zip(candidate, target))),
                "previous difference outside recorded operands")
        match = sum(x == y for x, y in zip(candidate, target))
        counts.update(previous=match, size=n, masks=len(old), raw=r["raw_equal"])
        counts[w["dependency"]] += 1
        print(w["id"], w["dependency"], f"object {r['raw_equal']} previous {match}/{n}",
              "previous fields", len(old), "now 0")
    print("PASS prior identities, digests and field sets", dict(counts))
    print("New equal bytes over previous candidates", counts["size"]-counts["previous"])


if __name__ == "__main__":
    compare()
