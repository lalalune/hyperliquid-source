"""Link eight disjoint TCP table methods from the registry-keys probe."""
import argparse
import itertools
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
U = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-rwlock-entry-link/rebuild.py"))
B, K, W, Q, J, R, S, T, F, digest, fields, read, require = (
    U[k] for k in ("B", "K", "W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
KEYS = "RE-012-node115-registry-keys"
DIGESTS = ("33c99a72013865997455cb95665920e3a5ce4e15de5d95b0141f56faa1432d07",
           "edf3338607a15049524390ee56b04ddd0f49804dc7a8b6c9faf7f08676d13635",
           "d5139b1cec6eddabfae3bf5d41b53039ee984d947d10a11d878323c2e3ebc056")
CAPACITY = "62b96848ba680b9b4b39461197f03a42e3883c2a02a9523a880d94e843ac9216"


def archive(args, packet, stamps, facts):
    path = args.prior / packet
    lock, report, source = [(path / name).read_bytes() for name in ("Cargo.lock", "records.json", "rebuilt.hex")]
    require(tuple(map(digest, (lock, report, source))) == stamps and
            json.loads(report)["target_sha256"] == S["TARGET"], "published reconstruction")
    facts.setdefault("inputs", {})[packet] = stamps
    return json.loads(report)["records"], bytes.fromhex(source.decode())


def objects(p, build, program, prefix=None):
    prefixes = (program, "net_utils-", "std-", "core-", "alloc-", "node115_base-", "rustc_hash-")
    paths = sorted(f for f in sorted(build.glob((prefix or program+"-*")+".*.rcgu.o"))
                   if f.name.split(".")[1].startswith(prefixes))
    p.symbols, _ = T["objects"](paths)


def members(p, w):
    for obj, t in p.symbols.values():
        if t["st_info"]["type"] == "STT_FUNC" and t["st_size"] == w["source_size"] and t.name.startswith(w["symbol"]):
            raw = obj.get_section(t["st_shndx"]).data()
            if digest(raw) == w["source_body_sha256"]:
                yield obj, t


def anchors(p):
    blob = (B["PACKET"] / "linked-comparison.json").read_bytes()
    require(digest(blob) == CAPACITY, "earlier sysroot constants")
    data = json.loads(blob)
    result = {}
    for row in data["records"]:
        v = int(row["id"].rsplit("-", 1)[1], 16)
        require(v not in p.rows and digest(read(p.text, v, p.frames[v]-v)) == row["linked_sha256"], "exact peer")
        for f in row["fields"]:
            if f["basis"] == "constant-references" and f["name"].startswith("anon."):
                q = f["destination"]
                j = v+f["offset"]
                require(struct.unpack("<i", read(p.text, j, 4))[0] == q+f["addend"]-j and
                        result.setdefault(f["name"], q) == q, "anonymous target")
    require(len(result) == 2, "two shared sysroot constants")
    return result


def options(p, obj, ref, anon):
    j, k, a, s = ref
    if s.name in p.imports:
        f = R["static_link"](p, obj, ref, {})
        return [f["destination"]], f["role"], s.name
    if T["report_name"](s.name) in anon:
        return [anon[T["report_name"](s.name)]], "sysroot", s.name
    x, y = p.resolve(obj, s)
    sec = x.get_section(y["st_shndx"])
    if sec.name == ".rodata.cst16":
        f = B["V"]["M"]["vector"](p, obj, ref)
        return [f["destination"]], "vector", f["support"]
    if "handle_alloc_error" in sec.name:
        f = R["static_link"](p, obj, ref, {})
        return [f["destination"]], "GOT", f["support"]
    raw = sec.data()
    hits = J["compatible"](p, raw, [(u, h, b, 4) for u, h, b, _ in fields(x, y)])
    require(hits, "compiler callee")
    choices = sorted(q for q, addr in p.got.items() if addr in hits) if k == 9 else sorted(hits)
    return choices, "GOT" if k == 9 else "callee", dict(candidates=hits, size=len(raw), compiler=digest(raw))


def trials(p, v, groups, facts, controls):
    attempts, matches = [], []
    for obj, t, code, refs in groups:
        specs = [options(p, obj, ref, facts["anonymous"]) for ref in refs]
        # The same compiler symbol must use one address throughout a function.
        variables = {}
        for (j, k, a, s), (opts, _, _) in zip(refs, specs):
            if len(opts) > 1:
                key = (k, s.name or str(j))
                require(variables.setdefault(key, opts) == opts, "identical operand choices")
        for combo in itertools.product(*variables.values()):
            design = dict(zip(variables, combo))
            data = bytearray(code)
            links = []
            for ref, (opts, role, support) in zip(refs, specs):
                j, k, a, s = ref
                target = opts[0] if len(opts) == 1 else design[k, s.name or str(j)]
                f = F["field"](ref, role, target, support)
                if len(opts) > 1:
                    f["basis"] = "whole-body trial"
                links.append(f)
                struct.pack_into("<i", data, j, target-v-j+a)
            sha = digest(data)
            attempts.append(dict(member=t.name, choices=list(combo), sha256=sha))
            if sha == p.rows[v]["target_body_sha256"]:
                matches.append((obj, t, links, specs))
    require(len(matches) == 1, "unique complete candidate")
    obj, t, links, specs = matches[0]
    facts["trials"][v] = attempts
    facts["sources"][v].update(name=t.name, member=obj.filename)
    for f, (opts, _, _) in zip(links, specs):
        controls.update((v, f["offset"], q) for q in opts if q != f["destination"])
    return links, []


def finish(p, compiled, predicted, facts, controls):
    result = Q["finish"](p, compiled, predicted, facts, controls)
    # Equal raw bytes can belong to different call_once bodies. Preserve
    # the winning symbol for each distinct target instead of one per hash.
    report = json.loads(result["linked-comparison.json"])
    for row in report["records"]:
        v = int(row["id"].rsplit("-", 1)[1], 16)
        src = facts["sources"][v]
        row.update(member=src["member"], symbol=T["report_name"](src["name"]))
    result["linked-comparison.json"] = (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()
    return result


def compare(args):
    p = S["Placement"](args.build)
    facts = U["registry"](p, args)
    p.alloc_error = U["anchor"](p, "alloc::alloc::handle_alloc_error")
    rows, raw = archive(args, KEYS, DIGESTS, facts)
    objects(p, args.build, "tcp_reports")
    groups, compiled, controls, predicted = {}, {}, set(), {}
    for w in rows:
        v = w["start"]
        if not 0x4760000 <= v < 0x4770000:
            continue
        candidates = list(members(p, w))
        require(len(candidates) == (2 if w["source_size"] == 150 else 1), "compiler candidates")
        variants = [U["member"](p, w, raw, obj, t, facts) for obj, t in candidates]
        if v in p.rows:
            groups[v] = variants
            compiled[w["source_body_sha256"]] = variants[0]
    require(len(groups) == 8 and len(facts["excluded"]) == 1, "bounded TCP methods")
    U["outside"](p)
    facts.update(anonymous=anchors(p), trials={}, capacity=CAPACITY)
    for v, variants in sorted(groups.items()):
        predicted[v] = trials(p, v, variants, facts, controls)
    edges = []
    for v, variants in sorted(groups.items()):
        obj, _, _, refs = next(group for group in variants if group[1].name == facts["sources"][v]["name"])
        for ref, link in zip(refs, predicted[v][0], strict=True):
            j, k, _, s = ref
            q = link["destination"]
            dst = p.got.get(q) if k == 9 else q
            if dst not in facts["sources"]:
                continue
            x, y = p.resolve(obj, s)
            require(x.get_section(y["st_shndx"]).name.endswith(facts["sources"][dst]["name"]),
                    "caller and callee symbol agreement")
            edges.append((v, j, dst))
    require(len(edges) == 14, "intra-group edges")
    facts["compiler_edges"] = edges
    return finish(p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
