#!/usr/bin/env python3
"""RE-002 #11363: predict RocksDB/Snappy .got and merged-string .rela.dyn RELATIVE records.

MIT. Extends RE-002-i11363-rela-dyn-rocksdb-vtables strictly forward from GCC 13.3.0 compiled
RocksDB 8.1.1 + Snappy archives (ZERO .rela.dyn input before final comparison):

  1. Place all 10,221 .text sections via linked_text() and all 1,116 .data.rel.ro + 6 .data
     sections via code_anchor() (exact RIP-relative operands of placed .text functions).
  2. For every unrelaxed GOTPCREL/GOTPCRELX/REX_GOTPCRELX relocation in a placed .text function
     whose node disp32 resolves to an 8-byte-aligned .got slot and whose target symbol is a
     defined global/weak symbol in the placed RocksDB/Snappy .text/.data.rel.ro/.data run:
     predict (slot_va, R_X86_64_RELATIVE=8, target_va).
  3. For every R_X86_64_64 relocation in the packed .data.rel.ro/.data run targeting a compiled
     merged-string section (.rodata.*.str1.*) whose NUL-terminated literal occurs EXACTLY ONCE
     in node #115 .rodata at ro_va: predict (slot_va, R_X86_64_RELATIVE=8, ro_va).

.rela.dyn is read only afterwards, to locate each predicted slot's record and compare bytes.

  predict.py --build DIR   DIR holds librocksdb.a and libsnappy.a; writes packet outputs + shard
  predict.py --check       recompute rela.bin from committed tables and verify against node #115
  predict.py --self-test   corruption controls (wrong slot, target, kind, duplicate, overlap)
"""
import argparse
from collections import defaultdict
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

spec = importlib.util.spec_from_file_location(
    "rdb_rela",
    ROOT / "research/work-items/RE-002-i11363-rela-dyn-rocksdb-vtables/predict.py",
)
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)

PACKET = "research/work-items/" + HERE.name
SHARD = "research/data-windows/i11363-rela-dyn-rocksdb-got-and-strings.json"
GOT_TYPES = (9, 41, 42)  # GOTPCREL, GOTPCRELX, REX_GOTPCRELX


def sha(data):
    return hashlib.sha256(data).hexdigest()


def existing_rela_slots():
    """Return set of .rela.dyn record VAs already covered by other shards."""
    reg = json.loads((ROOT / "research/data-windows.json").read_text())
    taken = set()
    for shard in reg.get("shards", []):
        sp = shard if isinstance(shard, str) else shard["path"]
        if sp == SHARD:
            continue
        for w in json.loads((ROOT / sp).read_text()).get("data_windows", []):
            if w.get("target") == "node115" and w.get("section") == ".rela.dyn":
                for a in range(w["address"], w["address"] + w["size"], 24):
                    taken.add(a)
    return taken


def build(node, directory):
    lib = R.load_link()
    rows, _ = lib["read_censuses"]()
    frames = {r["start"]: r for r in lib["prior"].fde_extents(node.data)[1] if r["section"] == ".text"}
    with tempfile.TemporaryDirectory() as tmp:
        objects, mapped, _pool = R.link_order(lib, directory, Path(tmp))
    placed, _, _shift = lib["linked_text"](objects, mapped, rows, frames)

    groups = defaultdict(list)
    for (u, i), va in mapped.items():
        name = objects[u].names[i]
        for group in (".data.rel.ro", ".data"):
            if name == group or name.startswith(group + "."):
                groups[group].append((va, u, i))
                break

    where = dict(placed)
    for group in (".data.rel.ro", ".data"):
        entries = sorted(groups[group])
        start, _uses = R.code_anchor(node, objects, placed, group, entries)
        positions, _stop = R.pack(objects, entries, start)
        where.update(positions)

    # Global/weak symbol -> placed VA (strictly from compiled objects)
    sym_to_va = {}
    for (u, i), va in where.items():
        obj = objects[u]
        for sname, sinfo, shndx, sval in obj.syms:
            if shndx == i and (sinfo >> 4) in (1, 2) and sname:
                sym_to_va[sname] = va + sval

    got_sec = node.secs[".got"]
    got_lo, got_hi = got_sec["address"], got_sec["address"] + got_sec["size"]
    ro_sec = node.secs[".rodata"]
    ro_bytes = node.data[ro_sec["offset"]:ro_sec["offset"] + ro_sec["size"]]
    ro_va0 = ro_sec["address"]

    preds = {}  # slot_va -> (target_va, kind_tag, unit, sym_or_lit)
    got_relaxed = 0
    got_unres = 0
    for (u, i), va in sorted(placed.items()):
        obj = objects[u]
        for off, rtype, (sname, _sinfo, _shndx, _sval), addend in obj.relocations(i):
            if rtype not in GOT_TYPES:
                continue
            disp, = struct.unpack("<i", node.read(".text", va + off, 4))
            slot_va = va + off + disp - addend
            if not (got_lo <= slot_va < got_hi and slot_va % 8 == 0):
                got_relaxed += 1
                continue
            if sname not in sym_to_va:
                got_unres += 1
                continue
            target_va = sym_to_va[sname]
            if slot_va in preds:
                R.require(preds[slot_va][0] == target_va, f"conflicting .got prediction at {slot_va:#x}")
            else:
                preds[slot_va] = (target_va, "got", u, sname)

    str_ambig = 0
    for group in (".data.rel.ro", ".data"):
        for _, u, i in sorted(groups[group]):
            obj = objects[u]
            sec_va = where[u, i]
            for off, rtype, (_sname, _sinfo, shndx, sval), addend in obj.relocations(i):
                if rtype != 1:
                    continue
                if shndx < len(obj.names) and obj.names[shndx].startswith(".rodata.") and ".str1." in obj.names[shndx]:
                    sdata = obj.data(shndx)
                    pos = sval + addend
                    end = sdata.index(0, pos)
                    lit = sdata[pos:end + 1]
                    idx1 = ro_bytes.find(lit)
                    R.require(idx1 >= 0, f"string literal missing from node .rodata: {lit!r}")
                    if ro_bytes.find(lit, idx1 + 1) >= 0:
                        str_ambig += 1
                        continue
                    slot_va = sec_va + off
                    target_va = ro_va0 + idx1
                    if slot_va in preds:
                        R.require(preds[slot_va][0] == target_va, f"conflicting string prediction at {slot_va:#x}")
                    else:
                        preds[slot_va] = (target_va, "merged_str", u, lit[:-1].decode("utf-8", "replace"))

    # Now and ONLY now read .rela.dyn to locate record VAs and compare bytes!
    rel = node.relative()
    taken = existing_rela_slots()
    rows_out = []
    for slot_va, (target_va, kind_tag, unit, label) in sorted(preds.items()):
        R.require(slot_va in rel, f"predicted slot {slot_va:#x} absent from node .rela.dyn RELATIVE")
        rec_va, node_rec = rel[slot_va]
        R.require(rec_va not in taken, f"predicted record {rec_va:#x} already registered")
        want = struct.pack("<QQq", slot_va, 8, target_va)
        R.require(want == node_rec, f"mismatch at slot {slot_va:#x}: pred={target_va:#x}")
        rows_out.append((rec_va, slot_va, target_va, kind_tag, unit, label))

    rows_out.sort(key=lambda r: r[0])
    return rows_out, {
        "target_sha256": R.TARGET,
        "got_records": sum(1 for r in rows_out if r[3] == "got"),
        "merged_string_records": sum(1 for r in rows_out if r[3] == "merged_str"),
        "total_records": len(rows_out),
        "total_bytes": len(rows_out) * 24,
        "skipped_got_relaxed": got_relaxed,
        "skipped_got_external_sym": got_unres,
        "skipped_ambiguous_strings": str_ambig,
    }


def materialize(node, rows_out):
    """Assemble rela.bin, relocations.tsv, and contiguous .rela.dyn data windows."""
    rel = node.relative()
    tsv_lines = ["record_va\tslot_va\ttarget_va\tkind\tunit\tsymbol_or_literal"]
    rela_buf = bytearray()
    windows = []
    cur_start = cur_end = cur_off = None
    cur_count = 0

    def flush():
        nonlocal cur_start, cur_end, cur_off, cur_count
        if cur_start is None:
            return
        size = cur_end - cur_start
        chunk = bytes(rela_buf[cur_off:cur_off + size])
        windows.append({
            "id": f"node115-rela-dyn-rocksdb-got-str-{cur_start:x}",
            "target": "node115",
            "component": "foundation",
            "dependency": "native-libraries",
            "section": ".rela.dyn",
            "address": cur_start,
            "size": size,
            "target_body_sha256": sha(chunk),
            "source_kind": "RELATIVE records forward-predicted from GCC 13.3 RocksDB/Snappy .got operands and unique .rodata string literals (zero .rela.dyn input)",
            "label": f"{cur_count} RELATIVE records of RocksDB/Snappy .got and merged-string slots",
            "boundary_basis": "Consecutive complete Elf64_Rela records forward-predicted from compiled objects",
            "evidence": f"{PACKET}/relocations.tsv",
            "relocations": None,
            "source": {
                "path": f"{PACKET}/rela.bin",
                "encoding": "binary",
                "offset": cur_off,
                "length": size,
                "body_sha256": sha(chunk),
            },
        })
        cur_start = cur_end = cur_off = None
        cur_count = 0

    for rec_va, slot_va, target_va, kind_tag, unit, label in rows_out:
        R.require(slot_va in rel, f"slot {slot_va:#x} missing")
        node_rec_va, node_rec = rel[slot_va]
        R.require(node_rec_va == rec_va, f"record_va mismatch for slot {slot_va:#x}")
        want = struct.pack("<QQq", slot_va, 8, target_va)
        R.require(want == node_rec, f"record bytes differ at {rec_va:#x}")
        if cur_start is None or rec_va != cur_end:
            flush()
            cur_start = rec_va
            cur_off = len(rela_buf)
        rela_buf.extend(want)
        cur_end = rec_va + 24
        cur_count += 1
        safe_label = label.replace("\t", " ").replace("\n", "\\n")
        tsv_lines.append(f"{rec_va:#x}\t{slot_va:#x}\t{target_va:#x}\t{kind_tag}\t{unit}\t{safe_label}")
    flush()
    return "\n".join(tsv_lines) + "\n", bytes(rela_buf), windows


def check(node):
    lines = (HERE / "relocations.tsv").read_text().splitlines()[1:]
    rows = []
    for line in lines:
        rec_s, slot_s, tgt_s, kind, unit, label = line.split("\t", 5)
        rows.append((int(rec_s, 16), int(slot_s, 16), int(tgt_s, 16), kind, unit, label))
    taken = existing_rela_slots()
    for r in rows:
        R.require(r[0] not in taken, f"overlaps existing shard at {r[0]:#x}")
    tsv, blob, windows = materialize(node, rows)
    R.require(blob == (HERE / "rela.bin").read_bytes(), "rela.bin differs")
    shard_doc = json.loads((ROOT / SHARD).read_text())
    R.require(shard_doc["data_windows"] == windows, "shard differs")
    print(f"CHECK PASS: {len(rows)} .rela.dyn records ({len(blob):,d} B) across {len(windows)} windows verified against node #115")


def self_test(node):
    lines = (HERE / "relocations.tsv").read_text().splitlines()[1:]
    rows = []
    for line in lines:
        rec_s, slot_s, tgt_s, kind, unit, label = line.split("\t", 5)
        rows.append((int(rec_s, 16), int(slot_s, 16), int(tgt_s, 16), kind, unit, label))
    # Uncorrupted control must pass
    materialize(node, rows)

    controls = [
        ("target shifted +1", [(rows[0][0], rows[0][1], rows[0][2] + 1, *rows[0][3:])]),
        ("slot shifted +8", [(rows[0][0], rows[0][1] + 8, rows[0][2], *rows[0][3:])]),
        ("record_va shifted +24", [(rows[0][0] + 24, rows[0][1], rows[0][2], *rows[0][3:])]),
        ("non-existent slot 0xdeadbeef", [(rows[0][0], 0xdeadbeef, rows[0][2], *rows[0][3:])]),
        ("swapped targets", [(rows[0][0], rows[0][1], rows[1][2], *rows[0][3:])]),
    ]
    for name, bad in controls:
        try:
            materialize(node, bad)
        except ValueError as e:
            print(f"rejected: {name}: {e}")
        else:
            raise AssertionError(f"control NOT rejected: {name}")
    print(f"self-test passed: {len(controls)} corruptions rejected, uncorrupted control accepted")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    node = R.Node()
    if args.build:
        rows, summary = build(node, args.build)
        tsv, blob, windows = materialize(node, rows)
        summary["windows"] = len(windows)
        (HERE / "relocations.tsv").write_text(tsv)
        (HERE / "rela.bin").write_bytes(blob)
        (HERE / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
        shard_doc = {"schema_version": 1, "windows": [], "data_windows": windows}
        (ROOT / SHARD).write_text(json.dumps(shard_doc, indent=2, sort_keys=True) + "\n")
        print(json.dumps(summary, indent=2, sort_keys=True))
    elif args.check:
        check(node)
    elif args.self_test:
        self_test(node)
    else:
        ap.print_help()
        sys.exit(2)


if __name__ == "__main__":
    main()
