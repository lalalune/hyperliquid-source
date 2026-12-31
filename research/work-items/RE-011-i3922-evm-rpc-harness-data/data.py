"""Compare the data objects that evm-rpc harness packets already commit with node #115 (offline).

Usage: python3 data.py [--write]   (run anywhere; paths are repository-relative)

Inputs are the committed objects.json/objects.bin/records.json of the harness packets in
PACKETS. A data object is taken when a registered node115 code window reads it through a
relocation whose committed record says "equal" and gives a node #115 address. The object
is then compared byte for byte with node #115 at that address:
  - relocation-free objects must be raw equal;
  - objects whose relocations are all abs64 must sit on zero-filled R_X86_64_RELATIVE
    slots of .rela.dyn (every slot in the extent), and each slot addend must name the
    address of the referenced object: a relocation-free data object whose bytes equal
    the node bytes there, or a compiled function whose record starts there.
Anything else is counted as skipped with its reason. --write regenerates records.json,
compiled.bin and the two shards.
"""
import bisect, collections, hashlib, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

PACKETS = ["RE-011-i3922-evm-rpc-server-macro", "RE-011-i3922-evm-rpc-register-error-debug",
           "RE-011-i3922-evm-rpc-log-bloom-filters", "RE-011-i3922-evm-rpc-json-from-str",
           "RE-011-i3922-evm-rpc-method-map-insert", "RE-011-i3922-evm-rpc-tokio-timeouts",
           "RE-011-i3922-evm-rpc-url-query-drop", "RE-011-i3922-evm-rpc-tcp-connect-drop",
           "RE-011-i3922-evm-rpc-fxhash-str", "RE-011-i3922-evm-rpc-batch4-objects"]
NODE = "artifacts/node/115/hl-node"
REL = "research/work-items/" + HERE.name
SHARDS = dict(fp="research/data-windows/fp-evm-rpc-harness-data.json",
              dep="research/data-windows/dep-evm-rpc-harness-data.json")


CODE = dict()


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Node:
    def __init__(self):
        self.d = (ROOT / NODE).read_bytes()
        allsec = sections(self.d)
        self.secs = [s for s in allsec if s["flags"] & 2 and s["type"] == 1 and not s["flags"] & 4]
        rela = next(s for s in allsec if s["name"] == ".rela.dyn")
        self.dyn = dict()
        for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
            slot, info, add = struct.unpack_from("<QQq", self.d, o)
            self.dyn[slot] = (info & 0xffffffff, add)
        self.slots = sorted(self.dyn)
        self.exe = [s for s in allsec if s["flags"] & 4 and s["type"] == 1]

    def section(self, a, n):
        for s in self.secs:
            if s["address"] <= a and a + n <= s["address"] + s["size"]:
                return s
        return None

    def read(self, a, n):
        s = self.section(a, n)
        return self.d[s["offset"] + a - s["address"]:][:n] if s else None

    def text(self, a, n):
        for s in self.exe:
            if s["address"] <= a and a + n <= s["address"] + s["size"]:
                return self.d[s["offset"] + a - s["address"]:][:n]
        return b""

    def inside(self, a, n):
        i = bisect.bisect_left(self.slots, a)
        j = bisect.bisect_left(self.slots, a + n)
        return set(s - a for s in self.slots[i:j])


def registry():
    """Registered node115 code windows, and data extents not written by this packet."""
    idx = json.loads((ROOT / "research/byte-windows.json").read_text())
    code = list(idx["windows"])
    for sh in idx["shards"]:
        code += json.loads((ROOT / sh).read_text())["windows"]
    code = dict((w["start"], w) for w in code if w["target"] == "node115")
    CODE.update(code)
    didx = json.loads((ROOT / "research/data-windows.json").read_text())
    data = list(didx.get("data_windows", []))
    for sh in didx["shards"]:
        if sh not in SHARDS.values():
            data += json.loads((ROOT / sh).read_text()).get("data_windows", [])
    taken = sorted((w["address"], w["address"] + w["size"]) for w in data if w["target"] == "node115")
    return code, taken


def overlaps(taken, a, n):
    i = bisect.bisect_left(taken, (a + n,))
    return any(s < a + n and a < e for s, e in taken[max(0, i - 64):i + 1])


def referent_ok(node, N, blob, starts, t, soff, dest):
    """The slot addend names the referenced object: a compiled function or relocation-free data."""
    if t["code"]:
        if (t["offset"] + (soff or 0), dest) in starts:
            return True
        w = CODE.get(dest)
        if soff or w is None or w["end"] - w["start"] != t["size"]:
            return False
        body = bytearray(blob[t["offset"]:t["offset"] + t["size"]])
        node_body = bytearray(node.text(dest, t["size"]))
        for x in t["relocations"]:
            width = 8 if x[1] == "abs64" else 4
            body[x[0]:x[0] + width] = bytes(width)
            node_body[x[0]:x[0] + width] = bytes(width)
        return body == node_body
    tb = blob[t["offset"]:t["offset"] + t["size"]]
    return not t["relocations"] and node.read(dest - (soff or 0), t["size"]) == tb


def check(node, N, blob, starts, o, a):
    """Return (relocation rows, None) when object o equals node bytes at a, else (None, reason)."""
    n = o["size"]
    src = blob[o["offset"]:o["offset"] + n]
    assert sha(src) == o["sha256"]
    tgt = node.read(a, n)
    if tgt is None:
        return None, "outside one data section"
    slots = node.inside(a, n)
    rel = []
    for off, form, add, sym, ti, soff, kind in o["relocations"]:
        if form != "abs64" or off not in slots or node.dyn[a + off][0] != 8:
            return None, "relocation not a RELATIVE slot"
        t = N[ti] if isinstance(ti, int) and ti >= 0 else None
        if t is None:
            return None, "relocation to an import"
        if not referent_ok(node, N, blob, starts, t, soff, node.dyn[a + off][1] - add):
            return None, "relocation referent not proved"
        rel.append(dict(offset=off, width=8, kind=8, addend=node.dyn[a + off][1]))
    if slots != set(x["offset"] for x in rel):
        return None, "unrecorded RELATIVE slot in extent"
    if any(tgt[x["offset"]:x["offset"] + 8] != bytes(8) for x in rel):
        return None, "relocated slot not zero-filled"
    if 8 * len(rel) >= n:
        return None, "only relocation fields (registry needs comparable bytes)"
    if bp.compare_data(src, tgt, rel, node.dyn, a)["raw_difference_offsets"]:
        return None, "bytes differ"
    for bit in (0, n // 2, n - 1):
        if any(x["offset"] <= bit < x["offset"] + 8 for x in rel):
            continue
        bad = bytearray(src)
        bad[bit] ^= 1
        got = bp.compare_data(bytes(bad), tgt, rel, node.dyn, a)["raw_difference_offsets"]
        assert got == [bit], "mutation control"
    return rel, None


def collect():
    node = Node()
    code, taken = registry()
    found, skipped = dict(), collections.Counter()
    for p in PACKETS:
        d = ROOT / "research/work-items" / p
        N = json.loads((d / "objects.json").read_text())
        blob = (d / "objects.bin").read_bytes()
        recs = json.loads((d / "records.json").read_text())["records"]
        starts = set((r["source_offset"], r["start"]) for r in recs)
        byname = collections.defaultdict(list)
        for i, o in enumerate(N):
            byname[o["name"]].append(i)
        for r in recs:
            w = code.get(r["start"])
            for q in r["relocations"]:
                ix = byname.get(q["symbol"], [])
                if len(ix) != 1 or N[ix[0]]["code"]:
                    continue
                a = q["target"]
                if w is None:
                    skipped["consumer not registered"] += 1
                    continue
                if q["result"] != "equal" or not isinstance(a, int):
                    skipped["reference not equal"] += 1
                    continue
                if a in found:
                    found[a]["consumers"] = sorted(set(found[a]["consumers"]) | set([hex(r["start"])]))
                    continue
                o = N[ix[0]]
                if overlaps(taken, a, o["size"]):
                    skipped["already registered"] += 1
                    continue
                rel, why = check(node, N, blob, starts, o, a)
                if why:
                    skipped[why] += 1
                    continue
                found[a] = dict(va=hex(a), size=o["size"], section=node.section(a, o["size"])["name"],
                                packet=p, object=o["name"], object_offset=o["offset"], sha256=o["sha256"],
                                relocations=rel, consumers=[hex(r["start"])], component=w["component"],
                                dependency=w.get("dependency"), reference=hex(q["offset"] + r["start"]))
    return node, found, skipped


def recheck():
    """Prove every committed record again from the packets and the node, without the registry."""
    node = Node()
    code, _ = registry()
    rows = json.loads((HERE / "records.json").read_text())["records"]
    blob = (HERE / "compiled.bin").read_bytes()
    pos, cache, rejected = 0, dict(), collections.Counter()
    for r in rows:
        if r["packet"] not in cache:
            d = ROOT / "research/work-items" / r["packet"]
            N = json.loads((d / "objects.json").read_text())
            pb = (d / "objects.bin").read_bytes()
            recs = json.loads((d / "records.json").read_text())["records"]
            cache[r["packet"]] = N, pb, set((x["source_offset"], x["start"]) for x in recs)
        N, pb, starts = cache[r["packet"]]
        o = next(x for x in N if x["name"] == r["object"] and x["offset"] == r["object_offset"])
        assert blob[pos:pos + r["size"]] == pb[o["offset"]:o["offset"] + o["size"]]
        rel, why = check(node, N, pb, starts, o, int(r["va"], 16))
        assert why is None and rel == r["relocations"], (r["va"], why)
        moved = check(node, N, pb, starts, o, int(r["va"], 16) + 1)[1]
        assert moved is not None, ("moved by one still equal", r["va"])
        rejected[moved] += 1
        for c in r["consumers"]:
            w = code[int(c, 16)]
            assert w["component"] == r["component"] or c != r["consumers"][0]
        pos += r["size"]
    assert pos == len(blob)
    print("control: every object one byte later is rejected", sorted(rejected.items()))
    return len(rows), pos


def window(node, r, i, pos, body):
    a = int(r["va"], 16)
    w = dict(id="node115-evm-rpc-hdata-%x" % a, target="node115", component=r["component"],
             label="Compiled %s object read by %s" % (r["section"], ", ".join(r["consumers"][:3])),
             section=r["section"], address=a, size=r["size"],
             target_body_sha256=sha(node.read(a, r["size"])),
             source=dict(path=REL + "/compiled.bin", encoding="binary", offset=pos,
                         length=r["size"], body_sha256=sha(body)),
             source_kind="rustc 1.95.0 harness data object (%s)" % r["packet"],
             boundary_basis="Complete compiled data object at an equal PC32 reference",
             evidence=REL + "/records.json", relocations=None)
    if r["relocations"]:
        w["relocations"] = dict(path=REL + "/records.json", pointer=["records", i, "relocations"])
    if r["dependency"]:
        w["dependency"] = r["dependency"]
    return w


def main():
    if "--check" in sys.argv:
        print("rechecked objects, bytes", *recheck())
        return
    node, found, skipped = collect()
    rows, end = [], 0
    for a in sorted(found):
        if a < end:
            skipped["overlaps another object of this packet"] += 1
            continue
        rows.append(found[a])
        end = a + found[a]["size"]
    by = collections.Counter((r["section"], bool(r["relocations"])) for r in rows)
    print("data objects", len(rows), "bytes", sum(r["size"] for r in rows))
    for k, v in sorted(by.items()):
        print("  ", k[0], "relative-relocated" if k[1] else "relocation-free", v)
    print("first-party", sum(1 for r in rows if not r["dependency"]),
          "dependency", sum(1 for r in rows if r["dependency"]))
    print("components", sorted(collections.Counter(r["component"] for r in rows).items()))
    for k, v in sorted(skipped.items()):
        print("skipped", k, v)
    if "--write" not in sys.argv:
        old = json.loads((HERE / "records.json").read_text())["records"]
        assert old == rows, "records.json is not reproduced"
        print("records.json reproduced")
        return
    parts = [(ROOT / "research/work-items" / r["packet"] / "objects.bin").read_bytes()
             [r["object_offset"]:r["object_offset"] + r["size"]] for r in rows]
    (HERE / "compiled.bin").write_bytes(b"".join(parts))
    (HERE / "records.json").write_text(json.dumps(dict(records=rows), indent=0, sort_keys=True) + "\n")
    shards, pos = dict(fp=[], dep=[]), 0
    for i, (r, body) in enumerate(zip(rows, parts)):
        shards["dep" if r["dependency"] else "fp"].append(window(node, r, i, pos, body))
        pos += r["size"]
    for k, path in SHARDS.items():
        out = dict(schema_version=1, windows=[], data_windows=shards[k])
        (ROOT / path).write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
