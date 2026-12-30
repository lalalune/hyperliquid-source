"""Compare one ThinLTO harness (copy of the box-new-uninit packet census; builds harness/ with crates.io path forks and keeps only the packet.json "only" extents) with the complete node 115 FDEs that have no comparison window.

census.py                          verify the stored records against the authenticated capture
census.py --build BUILD            compile the harness at each codegen-unit count of packet.json
census.py --write BUILD [BUILD2]   select from --build output; BUILD2 must reproduce BUILD
census.py --register               write the packet windows into the registry shard

The settings are in packet.json. Packets of the same part reuse this program through run(directory).
"""
from bisect import bisect_left
from collections import Counter, defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MIN_LITERAL = 36
SYSROOT = ("std", "core", "alloc")
helper = runpy.run_path(str(ROOT / "research/work-items/RE-002-i3929-serde-content-visitor-census/census.py"))


def digest(data):
    return sha256(data).hexdigest()


def owner(symbol, cfg):
    """Crate that owns a symbol. Functions and types of the harness itself earn nothing, except the harness
    functions that packet.json names in first_party: each is the stand-in for one first-party node function."""
    for prefix, crate in cfg.get("first_party", {}).items():
        if symbol.startswith(prefix):
            return crate
    if any(name in symbol for name in cfg["harness"]):
        return None
    v0 = re.match(r"_RNv(?:Nt)+Cs[0-9A-Za-z]+_(\d+)", symbol)
    if v0 and not symbol.startswith(("_RNvX", "_RINv")):  # a plain (non-generic, non-impl) path of a precompiled crate
        n = int(v0.group(1))
        name = symbol[v0.end():v0.end() + n]
        return name if name in SYSROOT and name in cfg["versions"] else None
    if not symbol.startswith("_ZN"):
        return None
    if "drop_in_place" in symbol:
        names = re.findall(r"(?<![A-Za-z0-9_.])([a-z][a-z0-9_]*)\.\.", symbol)
        names = [n for n in names if n in cfg["versions"] and n not in SYSROOT]
        return names[0] if names else None
    path = symbol.split("$LT$", 1)[-1] if re.match(r"_ZN\d+_\$LT\$", symbol) else symbol
    path = re.sub(r"^(\$RF\$|mut\$u20\$)+", "", path)
    for name in cfg["versions"]:
        if symbol.startswith("_ZN%d%s" % (len(name), name)) or path.startswith(name + ".."):
            return name
    return None


def image():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == NODE, "target digest")
    text, locations, _, frames = helper["load_node115_elf"](data)
    return data, text, locations, frames, text["offset"] - text["address"]


def functions(build, cfg):
    """Every function body of every ThinLTO build, with its relocation shape and symbol names."""
    found = defaultdict(set)
    for unit in cfg["codegen_units"]:
        objects = sorted((Path(build) / f"cgu{unit}").glob(cfg["binary"] + "-*.rcgu.o"))
        require(bool(objects), "missing build objects")
        for path in objects:
            for names, body, rels in helper["object_functions_xindex"](path.read_bytes()):
                found[bytes(body), tuple(rels)].update((n, unit) for n in names)
    return found


def allowed(rels, body):
    return all(k in (2, 4, 9, 22, 23, 41, 42) and body[o:o + 4] == bytes(4) for o, k, _ in rels) \
        and len(body) - 4 * len(rels) >= MIN_LITERAL


def fields(rels):
    """Relocation fields. The linker rewrites initial-exec TLS loads (kind 22) to immediates."""
    return [dict(offset=o, width=4, kind=k, addend=a, **({"relaxation": "gottpoff-ie-le"} if k == 22 else {}))
            for o, k, a in rels]


def first_party(location):
    return "z_vendor/" not in location and "z_forks/" not in location and not location.startswith("/rustc/")


def panic_locations(data, locations, shift, start, rels):
    """Panic locations that the target function refers to."""
    files = set()
    for f in rels:
        if f["kind"] == 2:
            p = start + f["offset"]
            va = p + int.from_bytes(data[p + shift:p + shift + 4], "little", signed=True) - f["addend"]
            if va in locations:
                files.add(locations[va])
    return sorted(files)


def select(build, registry, cfg):
    prefix = cfg["prefix"]
    data, text, locations, frames, shift = image()
    taken = sorted((w["start"], w["end"]) for w in registry["windows"]
                   if w["target"] == "node115" and not w["id"].startswith(prefix))
    free = defaultdict(list)
    for a, b in frames.items():
        i = bisect_left(taken, (b,))
        if not i or taken[i - 1][1] <= a:
            free[b - a].append(a)
    hits, stats = {}, Counter()
    for (body, rels), names in sorted(functions(build, cfg).items(), key=lambda kv: kv[0]):
        if len(body) not in free or not allowed(rels, body):
            continue
        owned = sorted((n, u) for n, u in names if owner(n, cfg))
        first = min((o - 3 * (k == 22) for o, k, _ in rels), default=len(body))
        for a in free[len(body)]:
            if cfg.get("only") and a not in cfg["only"]:
                continue
            target = data[a + shift:a + shift + len(body)]
            if body[:first] != target[:first]:
                continue
            try:
                res = compare(body, target, fields(rels))
            except ValueError:  # the target has no such TLS rewrite here
                continue
            if not res["relocation_qualified"]:
                continue
            if not owned:
                stats["harness or sysroot symbol"] += 1
                continue
            if any(first_party(x) for x in panic_locations(data, locations, shift, a, fields(rels))):
                stats["first-party location"] += 1
                continue
            old = hits.get(a)
            if old and old[3]["raw_equal_bytes"] >= res["raw_equal_bytes"]:
                continue
            hits[a] = body, rels, owned[0], res
    blob, offsets, records = bytearray(), {}, []
    for a, (body, rels, (symbol, units), res) in sorted(hits.items()):
        offset = offsets.setdefault(body, len(blob))
        if offset == len(blob):
            blob += body
        records.append(dict(
            id=f"{prefix}{a:x}", start=a, end=a + len(body),
            symbol=re.sub(r"\.llvm\.\d+$", "", symbol), crate=owner(symbol, cfg), codegen_units=units,
            source_offset=offset, source_body_sha256=digest(body),
            target_body_sha256=digest(data[a + shift:a + shift + len(body)]),
            locations=panic_locations(data, locations, shift, a, fields(rels)),
            raw_equal_bytes=res["raw_equal_bytes"], relocations=fields(rels)))
    return bytes(blob), dict(target_sha256=NODE, bodies_sha256=digest(bytes(blob)), excluded=dict(sorted(stats.items())),
                             totals=totals(records), records=records)


def totals(records):
    by = defaultdict(lambda: [0, 0])
    for r in records:
        by[r["crate"]][0] += 1
        by[r["crate"]][1] += r["end"] - r["start"]
    return dict(fdes=len(records), bytes=sum(r["end"] - r["start"] for r in records),
                raw_equal_bytes=sum(r["raw_equal_bytes"] for r in records),
                shapes=len({r["source_body_sha256"] for r in records}), by_crate=dict(sorted(by.items())))


def verify(doc, blob, cfg):
    data, text, locations, frames, shift = image()
    require(doc["target_sha256"] == NODE and digest(blob) == doc["bodies_sha256"], "stored digests")
    end = 0
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        require(a >= end and frames.get(a) == b, "complete disjoint FDE")
        end = b
        body, target = blob[r["source_offset"]:r["source_offset"] + b - a], data[a + shift:b + shift]
        rels = tuple((f["offset"], f["kind"], f["addend"]) for f in r["relocations"])
        require(digest(body) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"], "body digest")
        require(owner(r["symbol"], cfg) == r["crate"] and r["crate"] in cfg["versions"], "dependency symbol")
        require(bool(allowed(rels, body)), "relocation fields")
        files = panic_locations(data, locations, shift, a, r["relocations"])
        require(files == r["locations"] and not any(first_party(x) for x in files), "panic locations")
        res = compare(body, target, r["relocations"])
        require(res["relocation_qualified"] and res["raw_equal_bytes"] == r["raw_equal_bytes"], "comparison")
    require(json.loads(json.dumps(totals(doc["records"]))) == doc["totals"], "totals")
    return doc["totals"]


def windows(doc, cfg, rel):
    rows = []
    for i, r in enumerate(doc["records"]):
        crate, symbol = r["crate"], r["symbol"]
        rows.append(dict(
            id=r["id"], label=" ".join((crate, cfg["versions"][crate], symbol)), component="foundation",
            dependency="rust-std" if crate in SYSROOT else "vendored-crates", target="node115",
            start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=f"{rel}/bodies.bin", encoding="binary", offset=r["source_offset"],
                        length=r["end"] - r["start"], body_sha256=r["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO build of published crates",
            boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
            evidence=f"{rel}/census.json"))
        rows[-1].update(cfg.get("attribute", {}).get(r["id"], {}))
        if rows[-1].get("dependency") is None:
            rows[-1].pop("dependency", None)
        if r["relocations"]:
            rows[-1]["relocations"] = dict(path=f"{rel}/census.json", pointer=["records", i, "relocations"])
    return rows


def register(here, doc, cfg):
    rel = here.relative_to(ROOT).as_posix()
    shard, path = ROOT / cfg["shard"], ROOT / "research/byte-windows.json"
    registry = json.loads(path.read_text(encoding="utf-8"))
    rows = json.loads(shard.read_text(encoding="utf-8"))["windows"] if shard.exists() else []
    rows = [w for w in rows if not w["id"].startswith(cfg["prefix"])] + windows(doc, cfg, rel)
    rows.sort(key=lambda w: w["start"])
    shard.write_text(json.dumps(dict(schema_version=1, windows=rows), separators=(",", ":")) + "\n", encoding="utf-8")
    if cfg["shard"] not in registry["shards"]:
        registry["shards"].append(cfg["shard"])
    for name in ("bodies.bin", "census.json"):
        registry["evidence_sha256"][f"{rel}/{name}"] = digest((here / name).read_bytes())
    path.write_text(json.dumps(registry, separators=(",", ":")) + "\n", encoding="utf-8")
    print("registered", len(doc["records"]), "windows in", cfg["shard"])


FORKS = (("hyper", "0.14.16", "hyper-fork"), ("hyper-tls", "0.5.0", "hyper-tls-fork"))
TLS_DEP = "[dependencies.hyper]\nversion = \"0.14.2\""
TLS_DEV = "[dev-dependencies.hyper]"


def forks(src):
    """The harness uses crates.io hyper 0.14.16 and hyper-tls 0.5.0 as unmodified path copies, so that they can
    sit beside hyper 0.14.29. Copy them out of the cargo registry and point hyper-tls at the hyper copy."""
    fetch = src.parent / "fetch"
    (fetch / "src").mkdir(parents=True, exist_ok=True)
    (fetch / "src/lib.rs").write_text("", encoding="utf-8")
    deps = "".join("%s = \"=%s\"\n" % (name, version) for name, version, _ in FORKS)
    (fetch / "Cargo.toml").write_text("[package]\nname = \"fetch\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[dependencies]\n" + deps, encoding="utf-8")
    manifest = ["--manifest-path", str(fetch / "Cargo.toml")]
    subprocess.run(["cargo", "+1.95.0", "fetch", "--quiet"] + manifest, check=True)
    meta = json.loads(subprocess.run(["cargo", "+1.95.0", "metadata", "--format-version", "1"] + manifest,
                                     check=True, capture_output=True, text=True).stdout)
    for name, version, dest in FORKS:
        pkg = [p for p in meta["packages"] if p["name"] == name and p["version"] == version]
        require(len(pkg) == 1, "registry source of %s %s" % (name, version))
        shutil.copytree(Path(pkg[0]["manifest_path"]).parent, src / dest)
    toml = src / "hyper-tls-fork/Cargo.toml"
    text = toml.read_text(encoding="utf-8")
    require(TLS_DEP in text and TLS_DEV in text, "hyper-tls manifest")
    text = text.replace(TLS_DEP, "[dependencies.hyper]\npath = \"../hyper-fork\"")
    start = text.index(TLS_DEV)
    end = text.find("\n[", start + 1)
    text = text[:start] + (text[end + 1:] if end >= 0 else "")
    toml.write_text(text, encoding="utf-8")


def build(here, out, cfg):
    """ThinLTO builds with saved objects. Crates come from crates.io, pinned by harness/Cargo.lock. OUT must be new."""
    out = Path(out).resolve()
    src = out / "src"
    require(not out.exists(), "OUT must not exist yet")
    shutil.copytree(here / "harness", src)
    forks(src)
    target = out / "target"
    for unit in cfg["codegen_units"]:
        command = ["cargo", "+1.95.0", "build", "--release", "--locked", "--quiet", "--manifest-path", str(src / "Cargo.toml"),
                   "--config", "profile.release.package.%s.codegen-units=%d" % (cfg["package"], unit)]
        for old in (target / "release/deps").glob(cfg["binary"] + "-*.rcgu.o"):
            old.unlink()
        subprocess.run(command, check=True, env=dict(os.environ, RUSTFLAGS="-C save-temps -A warnings",
                                                    CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL="0"))
        kept = out / f"cgu{unit}"
        kept.mkdir(parents=True)
        objects = sorted((target / "release/deps").glob(cfg["binary"] + "-*.rcgu.o"))
        for path in objects:
            path.rename(kept / path.name)
        print("built codegen-units", unit, "objects", len(objects), flush=True)


def run(here, argv):
    here = Path(here)
    cfg = json.loads((here / "packet.json").read_text(encoding="utf-8"))
    if argv[:1] == ["--build"]:
        return build(here, argv[1], cfg)
    if argv[:1] == ["--write"]:
        registry = load_registry(ROOT)
        results = [select(b, registry, cfg) for b in argv[1:]]
        require(all(r == results[0] for r in results), "builds differ")
        blob, doc = results[0]
        (here / "bodies.bin").write_bytes(blob)
        (here / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
        print(len(results), "identical builds; excluded", doc["excluded"])
    doc = json.loads((here / "census.json").read_bytes())
    print("verified", json.dumps(verify(doc, (here / "bodies.bin").read_bytes(), cfg)))
    if argv[:1] == ["--register"]:
        register(here, doc, cfg)


if __name__ == "__main__":
    run(Path(__file__).resolve().parent, sys.argv[1:])
