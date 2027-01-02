#!/usr/bin/env python3
"RE-001 #3906: SeqMap<User, AbstractionCounters> duplicate-key visitors of node #115 (serde_json, rmp pair sequence, rmp bin bytes), foundation-p07."
import argparse
import collections
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "dupkey_verify", HERE.parent / "RE-001-node115-alt-indexmap-dupkey-visitors/verify.py")
dk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dk)
SHARD = ROOT / "research/byte-windows/foundation-p07-dupkey-abstraction-counters.json"
REL = HERE.relative_to(ROOT).as_posix()
READER = {0x46fefd0: "a serde_json StrRead pair sequence", 0x4707bf0: "an rmp_serde pair sequence", 0x47027b0: "rmp_serde bin bytes as a sequence"}


def compiled(objdir):
    "Every post-ThinLTO Pairs::visit_seq body with its relocation fields."
    out = {}
    for p in sorted(Path(objdir).glob("*.rcgu.o")):
        with open(p, "rb") as f:
            e = ELFFile(f)
            syms = e.get_section_by_name(".symtab")
            for s in e.iter_sections():
                if not (s.name.startswith(".text.") and "Pairs" in s.name and "visit_seq" in s.name):
                    continue
                rows, callees = [], []
                rs = e.get_section_by_name(".rela" + s.name)
                for r in (rs.iter_relocations() if rs else []):
                    k = r["r_info_type"]
                    row = dict(offset=r["r_offset"], width=4, kind=k, addend=r["r_addend"])
                    if k == 22:
                        row["relaxation"] = "gottpoff-ie-le"
                    rows.append(row)
                    callees.append(syms.get_symbol(r["r_info_sym"]).name)
                body = s.data()
                rows.sort(key=lambda x: x["offset"])
                key = (hashlib.sha256(body).hexdigest(), json.dumps(rows))
                out.setdefault(key, (s.name[6:], body, rows, any("visit_u8" in c for c in callees)))
    return [out[k] for k in sorted(out)]


def registered():
    main = ROOT / "research/byte-windows.json"
    files = [main] + [ROOT / p for p in json.loads(main.read_bytes())["shards"]]
    return {w["start"] for f in files if f != SHARD and f.is_file()
            for w in json.loads(f.read_bytes())["windows"] if w["target"] == "node115"}


def census_from(objdir):
    raw, text_addr, text_off, _plt, fdes = dk.load_node_index(ROOT / dk.TARGET_REL)
    bylen = collections.defaultdict(list)
    for a, n in fdes.items():
        bylen[n].append(a)
    taken = registered()
    hits = {}
    for name, body, rows, bytes_seq in compiled(objdir):
        for a in sorted(bylen[len(body)]):
            if a in taken or a not in READER:
                continue
            tb = raw[text_off + a - text_addr:text_off + a - text_addr + len(body)]
            if b"cate key" not in tb:
                continue
            try:
                res = bp.compare(body, tb, rows)
            except Exception:
                continue
            if res["relocation_qualified"]:
                hits.setdefault(a, []).append((name, body, rows, bytes_seq, tb, res))
    blob, offsets, windows = bytearray(), {}, []
    for a in sorted(hits):
        name, body, rows, bytes_seq, tb, res = hits[a][0]
        if body not in offsets:
            offsets[body] = len(blob)
            blob += body
        kind = "rmp_serde bin bytes as a sequence" if bytes_seq else "pair sequence"
        windows.append(dict(
            id=f"node115-fp07-dupkey-abstraction-counters-{a:x}",
            label=f"Duplicate-rejecting IndexMap sequence visitor, SeqMap<User, AbstractionCounters> Pairs::visit_seq over {READER[a]} ({a:#x})",
            component="foundation", dependency=None,
            source_kind="Independent Rust 1.95.0 rebuild, 16 codegen units, hashbrown with allocator-api2, serde_json 1.0.154 readers instantiated in the library crate, plus never-inlined IndexMap lookups (get, contains_key, get_index_of, swap_remove) on each SeqMap key/value pair so IndexMap::hash keeps out-of-line callers",
            start=a, end=a + len(body), body_offset=offsets[body],
            body_sha256=hashlib.sha256(body).hexdigest(), target_body_sha256=hashlib.sha256(tb).hexdigest(),
            raw_equal_bytes=res["raw_equal_bytes"], relocations=rows, compiled_symbol=name,
            fits=len(hits[a])))
    return dict(schema_version=1, target="node115", target_path=dk.TARGET_REL, target_sha256=dk.TARGET_SHA256,
                bodies_sha256=hashlib.sha256(blob).hexdigest(), bodies_bytes=len(blob),
                window_count=len(windows), total_bytes=sum(w["end"] - w["start"] for w in windows),
                total_raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows), windows=windows), bytes(blob)


def shard(census):
    out, seen = [], set()
    for i, w in enumerate(census["windows"]):
        if w["start"] in seen:
            raise ValueError('duplicate window')
        seen.add(w["start"])
        n = w["end"] - w["start"]
        out.append(dict(
            id=w["id"], label=w["label"], component=w["component"], target="node115",
            start=w["start"], end=w["end"], target_body_sha256=w["target_body_sha256"],
            source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=w["body_offset"], length=n,
                        body_sha256=w["body_sha256"]),
            source_kind=w["source_kind"],
            boundary_basis="Complete #115 .eh_frame FDE and post-ThinLTO function section of equal length",
            evidence=f"{REL}/census.json",
            relocations=dict(path=f"{REL}/census.json", pointer=["windows", i, "relocations"])))
    return dict(schema_version=1, windows=out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", type=Path, help="objects directory written by build.sh")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--register", action="store_true", help="add the shard to research/byte-windows.json and pin the evidence digests")
    a = ap.parse_args()
    if a.write:
        census, blob = census_from(a.rebuild)
        (HERE / "census.json").write_text(json.dumps(census, indent=1) + "\n")
        (HERE / "bodies.bin").write_bytes(blob)
        SHARD.write_text(json.dumps(shard(census), separators=(",", ":")) + "\n")
    if a.register:
        index_path = ROOT / "research/byte-windows.json"
        index = json.loads(index_path.read_bytes())
        rel_shard = SHARD.relative_to(ROOT).as_posix()
        if rel_shard not in index["shards"]:
            index["shards"] = sorted(index["shards"] + [rel_shard])
        for name in ("bodies.bin", "census.json"):
            index["evidence_sha256"][f"{REL}/{name}"] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
        index["evidence_sha256"] = dict(sorted(index["evidence_sha256"].items()))
        index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
    census = json.loads((HERE / "census.json").read_bytes())
    bp.require(json.loads(SHARD.read_bytes()) == shard(census), "shard drift")
    if a.rebuild and not a.write:
        again, blob = census_from(a.rebuild)
        bp.require([w["start"] for w in again["windows"]] == [w["start"] for w in census["windows"]]
                   and blob == (HERE / "bodies.bin").read_bytes(), "rebuild drift")
    r = dk.verify_packet(HERE, a.rebuild, a.self_test)
    print(HERE.name, dk.TARGET_SHA256)
    print("windows", r["windows"], "bytes", r["bytes"], "raw equal", r["raw_equal_bytes"],
          "ambiguous", sum(w["fits"] > 1 for w in census["windows"]), "controls rejected", r["controls_rejected"])


if __name__ == "__main__":
    main()
