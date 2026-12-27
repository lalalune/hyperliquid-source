#!/usr/bin/env python3
"RE-001 #3906: the SeqMap<User, SpotUserState> JSON pair-sequence visitor (Pairs::visit_seq) of node #115 (foundation part p02)."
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
WITHDRAWN = HERE / "withdrawn.json"
REASON = ("Not registered: RE-001-node115-alt-dec24-seqmap-visitors registered the same extent from its own compiled "
          "build first (node115-fa-dec24-seqmap-2b58580); this packet keeps the independent rebuild and its control.")
REL = HERE.relative_to(ROOT).as_posix()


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
    mine = {w["start"] for w in json.loads(WITHDRAWN.read_bytes())["windows"]} if WITHDRAWN.is_file() else set()
    return {w["start"] for f in files if f.is_file()
            for w in json.loads(f.read_bytes())["windows"] if w["target"] == "node115"} - mine


def census_from(objdir):
    raw, text_addr, text_off, _plt, fdes = dk.load_node_index(ROOT / dk.TARGET_REL)
    bylen = collections.defaultdict(list)
    for a, n in fdes.items():
        bylen[n].append(a)
    taken = registered()
    hits = {}
    for name, body, rows, bytes_seq in compiled(objdir):
        for a in sorted(bylen[len(body)]):
            if a in taken:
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
            id=f"node115-foundation-seqmap-json-spot-p02-{a:x}",
            label=f"Duplicate-rejecting IndexMap sequence visitor, SeqMap Pairs::visit_seq over {kind} ({a:#x})",
            component="foundation", dependency=None,
            source_kind="Independent Rust 1.95.0 rebuild, 16 codegen units, hashbrown with allocator-api2, serde_json 1.0.154 readers instantiated in the library crate, three lookup users of the SpotUserState map",
            start=a, end=a + len(body), body_offset=offsets[body],
            body_sha256=hashlib.sha256(body).hexdigest(), target_body_sha256=hashlib.sha256(tb).hexdigest(),
            raw_equal_bytes=res["raw_equal_bytes"], relocations=rows, compiled_symbol=name,
            fits=len(hits[a])))
    return dict(schema_version=1, target="node115", target_path=dk.TARGET_REL, target_sha256=dk.TARGET_SHA256,
                bodies_sha256=hashlib.sha256(blob).hexdigest(), bodies_bytes=len(blob),
                window_count=len(windows), total_bytes=sum(w["end"] - w["start"] for w in windows),
                total_raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows), windows=windows), bytes(blob)


def shard(census):
    out = []
    for i, w in enumerate(census["windows"]):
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


EXPECTED_OFFLINE_LOG_EXACT = ['$ bash research/work-items/RE-001-node115-foundation-seqmap-json-spot-p02/run.sh $TMPDIR/runp', '== target', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '== toolchain', 'rustc 1.95.0 (59807616e 2026-04-14)', 'cargo 1.95.0 (f2d3ce0bd 2026-03-21)', '== build A: harness as committed (16 codegen units)', 'warning: struct `MarkerWriteError` is never constructed', '   --> /home/user/w/foundation-p02/src/node115-db/vendor/rmp-0.8.14/src/decode/mod.rs:173:8', '    |', '173 | struct MarkerWriteError<E: RmpReadErr>(E);', '    |        ^^^^^^^^^^^^^^^^', '    |', '    = note: `#[warn(dead_code)]` (part of `#[warn(unused)]`) on by default', '', 'warning: unused imports: `AbstractionCounters` and `CumFunding`', ' --> l/src/book.rs:3:12', '  |', '3 | use exch::{AbstractionCounters, CloidTracker, CumFunding, Date, Position, RawVlm, ScaledVlm, SeqMap, FastSeqMap, UserBalance, UserFee...', '  |            ^^^^^^^^^^^^^^^^^^^                ^^^^^^^^^^', '  |', '  = note: `#[warn(unused_imports)]` (part of `#[warn(unused)]`) on by default', '', 'warning: unused import: `std::num::NonZeroU64`', ' --> l/src/book.rs:5:5', '  |', '5 | use std::num::NonZeroU64;', '  |     ^^^^^^^^^^^^^^^^^^^^', '', 'ea047caff4e2532250a4035723abbb92851d7351f52ca0570ae723da25eb155d', '== verify A', 'RE-001-node115-foundation-seqmap-json-spot-p02 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'windows 1 bytes 1082 raw equal 968 ambiguous 0 controls rejected 6', '== build B: control without the three lookup users of the SpotUserState map', 'control B: Pairs::visit_seq bodies 73 of 1082 bytes 0 windows matched []', 'EXIT 0', '$ python3 ~/bin/overlaps.py', '200632 windows 0 overlaps', 'overlaps exit 0', '', '== withdrawal (main registered node115-fa-dec24-seqmap-2b58580 first)', '$ python3 research/work-items/RE-001-node115-foundation-seqmap-json-spot-p02/verify.py --rebuild $TMPDIR/sj/objects --write --self-test   (build A objects; writes withdrawn.json)', 'RE-001-node115-foundation-seqmap-json-spot-p02 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'windows 1 bytes 1082 raw equal 968 ambiguous 0 controls rejected 6', '$ python3 ~/bin/overlaps.py', '261501 windows 0 overlaps']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", type=Path, help="objects directory written by build.sh")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.write:
        census, blob = census_from(a.rebuild)
        (HERE / "census.json").write_text(json.dumps(census, indent=1) + "\n")
        (HERE / "bodies.bin").write_bytes(blob)
        WITHDRAWN.write_text(json.dumps(dict(reason=REASON, **shard(census)), indent=1) + "\n")
    census = json.loads((HERE / "census.json").read_bytes())
    bp.require(json.loads(WITHDRAWN.read_bytes()) == dict(reason=REASON, **shard(census)), "withdrawn rows drift")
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
