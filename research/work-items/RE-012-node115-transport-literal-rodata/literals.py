"""Register .rodata literals of node 115 that transport code references and our own builds compile.

A target qualifies when (1) a registered first-party transport function references it RIP-relative,
(2) a compiled object of one of the listed builds holds a relocation-free .rodata input section whose
bytes equal the target bytes, placed by the in-section offset of a PC32 reference to that section,
(3) the placement is unique and neither one-byte shift of it is equal, and (4) every function of the
whole binary that references a byte of the extent lies inside a registered first-party transport
window. Static analysis of the ELF and our own objects only; nothing is executed.
Usage, from the repository root: literals.py OUT [--register]
"""
import argparse
import bisect
import collections
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE.with_name("RE-002-node115-data-objects")),
                str(HERE.with_name("RE-012-node115-transport-data-references")), str(ROOT / "tools")]
import objects
import scan
import data_refs
import byte_progress as bp

BUILDS = {"frame": "research/work-items/RE-012-node115-rpc-frame-read-poll-partial --features connect",
          "write": "research/work-items/RE-012-node115-client-write-poll-partial --features write,wframe,wconnect",
          "semaphore": "research/work-items/RE-012-node115-ip-semaphore-constructor",
          "src": "src/net-utils --all-features"}
INDEX = "research/data-windows.json"
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()
SHARD = "research/data-windows/fp-transport-literal.json"


def digest(b):
    return hashlib.sha256(b).hexdigest()


def require(ok, what):
    if not ok:
        raise SystemExit("FAILED: " + what)


def sources():
    text = []
    for spec in BUILDS.values():
        base = ROOT / spec.split()[0]
        folder = base / "src" if base.name == "net-utils" else base / "net-utils/src"
        require(folder.is_dir(), "net-utils copy of " + spec)
        text += [f.read_text(errors="replace") for f in sorted(folder.rglob("*.rs"))]
    return "\n".join(text)


def elsewhere():
    text = []
    for f in sorted((ROOT / "src").rglob("*.rs")):
        rel = f.relative_to(ROOT / "src").as_posix()
        if rel.startswith("net-utils/") or "/tests/" in rel or rel.endswith("tests.rs") or "/vendor/" in rel:
            continue
        text.append(f.read_text(errors="replace"))
    return "\n".join(text)


def in_source(body, text):
    runs = re.findall(rb"[\x20-\x7e]{3,}", body)
    return bool(runs) and all(r.decode() in text for r in runs)


def compiled(out):
    found = collections.defaultdict(set)
    for key in BUILDS:
        paths = sorted((out / key / "release/deps").glob("*.o"))
        require(bool(paths), "objects of build " + key)
        for obj in objects.load(paths):
            names = {f[3]: f[0] for _, f in obj.funcs}
            for sec, s in enumerate(obj.secs):
                if not (s[1] == 1 and s[2] & objects.EXEC):
                    continue
                for off, kind, sym, add in obj.rela(sec):
                    if kind != 2:
                        continue
                    _, _, _, ro, value, _ = obj.syms[sym]
                    if not 0 < ro < len(obj.secs):
                        continue
                    name, typ, flags, _, size, _, align = obj.secs[ro]
                    inner = value + add + 4
                    if typ != 1 or not name.startswith(".rodata") or obj.rela(ro) or not 0 <= inner < size:
                        continue
                    user = names.get(sec, s[0])
                    if flags == objects.ALLOC and name.startswith(".rodata.") and size >= 4:
                        found[inner, obj.body(ro)].add((key, name, max(align, 1), user))
                    elif flags == objects.ALLOC | objects.MERGE | objects.STRINGS:
                        whole = obj.body(ro)
                        begin = whole.rfind(b"\0", 0, inner) + 1
                        end = whole.find(b"\0", inner)
                        if end >= 0 and end + 1 - begin >= 4:
                            found[inner - begin, whole[begin:end + 1]].add((key, name + " string", 1, user))
    return found


def owners(node, extents):
    cache = scan.load()
    require(cache["sha256"] == scan.SHA256, "xref cache target")
    funcs, refs = cache["funcs"], cache["refs"]
    windows = {}
    for r in data_refs.registry():
        windows[r["start"]] = (r["end"], r.get("component"), r.get("dependency") or "")
    starts = sorted(extents)
    users = collections.defaultdict(set)
    for i in range(0, len(refs), 5):
        t = refs[i + 2]
        k = bisect.bisect_right(starts, t) - 1
        if k >= 0 and t < starts[k] + extents[starts[k]]:
            users[starts[k]].add(funcs[refs[i]][0])
    out = {}
    for a in starts:
        rows = [windows.get(f) for f in sorted(users[a])]
        ok = bool(rows) and all(w is not None and w[1] == "transport" and not w[2] for w in rows)
        out[a] = (ok, sorted(users[a]), rows)
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("out", type=Path)
    p.add_argument("--register", action="store_true")
    args = p.parse_args()
    node = scan.Node()
    blob = node.data
    secs = data_refs.sections(blob)
    taken = []
    for lo, hi, wid, comp, dep in data_refs.data_windows():
        if not wid.startswith("node115-transport-literal-"):
            taken.append((lo, hi))
    taken.sort()
    los = [t[0] for t in taken]

    def free(a, n):
        k = bisect.bisect_right(los, a + n - 1) - 1
        return not (k >= 0 and taken[k][1] > a)

    targets = collections.defaultdict(set)
    for line in (HERE.with_name("RE-012-node115-transport-data-references") / "references.tsv").read_text().splitlines()[1:]:
        f = line.split("\t")
        if f[1] == ".rodata":
            targets[int(f[0], 16)].update(f[6].split())
    found = compiled(args.out)
    text = sources()
    other = elsewhere()
    byinner = collections.defaultdict(list)
    for (inner, body), uses in found.items():
        byinner[inner].append((body, uses))
    placed, ambiguous, nomatch = {}, [], 0
    for t in sorted(targets):
        hits = set()
        for inner, rows in byinner.items():
            a = t - inner
            for body, uses in rows:
                n = len(body)
                if node.section(a) != ".rodata" or node.section(a + n - 1) != ".rodata":
                    continue
                align = max(u[2] for u in uses)
                if a % align or node.read(a, n) != body:
                    continue
                if body in (node.read(a - 1, n), node.read(a + 1, n)):
                    continue
                if any(u[1].endswith(" string") for u in uses) and node.read(a - 1, 1) != b"\0":
                    continue
                hits.add((a, body, tuple(sorted(uses))))
        spans = {(a, len(b)) for a, b, _ in hits}
        if not hits:
            nomatch += 1
        elif len(spans) > 1:
            ambiguous.append((t, sorted(spans)))
        else:
            a, body, uses = sorted(hits)[0]
            if free(a, len(body)):
                placed.setdefault(a, (body, uses, set()))[2].add(t)
    own = owners(node, {a: len(v[0]) for a, v in placed.items()})
    records, rows, data, shared = [], [], bytearray(), []
    for a in sorted(placed):
        body, uses, refs = placed[a]
        ok, users, wins = own[a]
        ok = any(w is not None and w[1] == "transport" and not w[2] for w in wins)
        firstparty = all(re.match(r"_ZN(9net_utils|[0-9]+_\$LT\$net_utils\.\.)", u[3]) for u in uses)
        firstparty = firstparty and in_source(body, text)
        if not any(u[1].endswith(" string") for u in uses) and len(body) < 8:
            firstparty, wins = False, wins + [(0, "plain literal shorter than 8 bytes", "")]
        clash = [r.decode() for r in re.findall(rb"[\x20-\x7e]{6,}", body) if r.decode() in other]
        if clash:
            firstparty, wins = False, wins + [(0, "text also in another first-party crate: " + clash[0], "")]
        if not firstparty:
            ok = False
            wins = wins + [(0, "compiled user " + " ".join(sorted({u[3][:60] for u in uses})), "")]
        if not ok:
            shared.append((a, len(body), users, [w and w[1] for w in wins]))
            continue
        records.append(dict(va=hex(a), size=len(body), targets=[hex(t) for t in sorted(refs)],
                            consumers=[hex(u) for u in users], builds=sorted({u[0] for u in uses}),
                            input_section=sorted({u[1] for u in uses})[0],
                            compiled_users=sorted({u[3] for u in uses}),
                            text=body.decode("latin-1")))
        h = digest(body)
        rows.append(dict(id=f"node115-transport-literal-{a:x}", target="node115", component="transport",
                         label="net_utils literal for " + " ".join(hex(u) for u in users),
                         section=".rodata", address=a, size=len(body), target_body_sha256=h,
                         source=dict(path=SOURCE, encoding="binary", offset=len(data), length=len(body),
                                     body_sha256=h),
                         source_kind="rustc 1.95.0 unmerged data",
                         boundary_basis="Complete relocation-free input section placed by a PC32 reference",
                         evidence=REPORT, relocations=None))
        data.extend(body)
    print("targets", len(targets), "no compiled match", nomatch, "ambiguous", len(ambiguous),
          "placed", len(placed), "registered", len(rows), "bytes", len(data), "shared or unowned", len(shared))
    for t, spans in ambiguous:
        print("ambiguous", hex(t), [(hex(a), n) for a, n in spans])
    for a, n, users, comps in shared:
        print("not-transport-only", hex(a), n, [hex(u) for u in users], comps)
    for r in records:
        print("register", r["va"], r["size"], ",".join(r["consumers"]), repr(r["text"])[:70])
    report = (json.dumps(dict(target_sha256=scan.SHA256, builds=BUILDS, records=records,
                              not_transport_only=[dict(va=hex(a), size=n, users=[hex(u) for u in us],
                                                       components=c) for a, n, us, c in shared]),
                         indent=1, sort_keys=True) + "\n").encode()
    shard = dict(schema_version=1, windows=[], data_windows=rows)
    if args.register:
        (ROOT / SOURCE).write_bytes(bytes(data))
        (ROOT / REPORT).write_bytes(report)
        (ROOT / SHARD).write_text(json.dumps(shard, indent=1, sort_keys=True) + "\n")
        index = json.loads((ROOT / INDEX).read_text())
        index["evidence_sha256"].update({SOURCE: digest(bytes(data)), REPORT: digest(report)})
        if SHARD not in index.setdefault("shards", []):
            index["shards"].append(SHARD)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
    require((ROOT / SOURCE).read_bytes() == bytes(data) and (ROOT / REPORT).read_bytes() == report
            and json.loads((ROOT / SHARD).read_text()) == shard, "replay equals committed files")
    print("replay equals committed records, payload and shard")
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    covered = [r for r in bp.load_coverage(ROOT, INDEX, components)["data_windows"] if r["evidence"] == REPORT]
    require(len(covered) == len(rows) and all(r["raw_equal"] and not r["relocation_bytes"] for r in covered),
            "catalogue comparison")
    print("catalogue loader: all", len(covered), "windows raw-equal without relocation bytes")


if __name__ == "__main__":
    main()
