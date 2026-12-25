#!/usr/bin/env python3
"""RE-002 #11363: predict all 1,023 jemalloc .rela.dyn RELATIVE records from source link.

MIT. Derives every R_X86_64_RELATIVE record (slot_va, 8, target_va) of tikv-jemalloc-sys 0.6.1+5.3.0
strictly forward from the GCC 13.3.0 compiled archive libjemalloc_pic.a (ZERO .rela.dyn input before
final comparison):

  1. Link libjemalloc_pic.a with rust-lld using the 10 public roots of
     RE-002-node115-jemalloc-source-link to establish the exact surviving input section order.
  2. Place all 1,165 .text sections via text_locations() (verified against all FDE extents and
     census hashes).
  3. Anchor all 89 .data.rel.ro sections (64 agreeing code operands), 49 .data sections (129
     agreeing code operands), and 165 .bss sections (3,358 agreeing code operands) strictly from
     RIP-relative operands of the placed .text functions (NEVER from .rela.dyn).
  4. Place all 670 merged .rodata fragments via merge_addresses() (641 unique in .rodata, 29
     unique in the RocksDB merge interval).
  5. Emit one (slot_va, 8, target_va) prediction for every R_X86_64_64 relocation inside the
     placed .data.rel.ro and .data runs (966 + 53 = 1,019) and every unrelaxed GOTPCREL/GOTPCRELX/
     REX_GOTPCRELX .got slot in the placed .text run targeting a placed jemalloc symbol (4).

.rela.dyn is read only afterwards, to locate each predicted slot's record and verify all 24 bytes.

  predict.py --jemalloc-dir DIR   DIR is tikv-jemalloc-sys-*/out; writes packet outputs + shard
  predict.py --check              recompute rela.bin from committed tables and verify against node #115
  predict.py --self-test          corruption controls (wrong target, slot, record_va, missing, swap)
"""
import argparse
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

spec_r = importlib.util.spec_from_file_location(
    "rdb_rela",
    ROOT / "research/work-items/RE-002-i11363-rela-dyn-rocksdb-vtables/predict.py",
)
R = importlib.util.module_from_spec(spec_r)
spec_r.loader.exec_module(R)

spec_j = importlib.util.spec_from_file_location(
    "jem_link",
    ROOT / "research/work-items/RE-002-node115-jemalloc-source-link/rebuild.py",
)
J = importlib.util.module_from_spec(spec_j)
spec_j.loader.exec_module(J)

PACKET = "research/work-items/" + HERE.name
SHARD = "research/data-windows/i11363-rela-dyn-jemalloc.json"
GOT_TYPES = (9, 41, 42)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def existing_rela_slots():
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


def build(node, jem_dir):
    rows = J.inputs()
    frames = {r["start"]: r for r in J.db.prior.fde_extents(node.data)[1] if r["section"] == ".text"}
    with tempfile.TemporaryDirectory() as tmp:
        linked, objects, groups, merged, fingerprint = J.probe(jem_dir, Path(tmp))

    placed, _rev, _shift = J.text_locations(objects, groups[".text"], rows, frames)
    ro_sec = node.secs[".rodata"]
    ro_bytes = node.data[ro_sec["offset"]:ro_sec["offset"] + ro_sec["size"]]
    ro_va0 = ro_sec["address"]
    pools, _report, _ranges = J.merge_addresses(linked, merged, ro_bytes, ro_va0)

    where = dict(placed)
    anchor_info = {}
    for grp in (".data.rel.ro", ".data", ".bss"):
        entries = sorted(groups[grp])
        start, uses = R.code_anchor(node, objects, placed, grp, entries)
        positions, stop = R.pack(objects, entries, start)
        where.update(positions)
        anchor_info[grp] = {
            "start": f"{start:#x}",
            "end": f"{stop:#x}",
            "sections": len(entries),
            "agreeing_code_operands": uses,
        }

    sym_to_va = {}
    for (u, i), va in where.items():
        obj = objects[u]
        for sname, sinfo, shndx, sval in obj.syms:
            if shndx == i and (sinfo >> 4) in (1, 2) and sname:
                sym_to_va[sname] = va + sval

    preds = {}
    for grp in (".data.rel.ro", ".data"):
        for _, u, i in sorted(groups[grp]):
            obj = objects[u]
            sec_va = where[u, i]
            for off, rtype, (sname, _sinfo, shndx, sval), addend in obj.relocations(i):
                R.require(rtype == 1, f"unexpected data reloc type {rtype} in {u}:{obj.names[i]}")
                slot_va = sec_va + off
                target_va = None
                label = sname
                if shndx != 0 and (u, shndx) in where:
                    target_va = where[u, shndx] + sval + addend
                    if not label:
                        label = f"{obj.names[shndx]}+{sval + addend:#x}"
                elif shndx != 0 and shndx < len(obj.names) and obj.names[shndx].startswith(".rodata."):
                    sec_name = obj.names[shndx]
                    if ".str1." in sec_name:
                        w = int(sec_name.split(".str1.")[1])
                        sdata = obj.data(shndx)
                        pos = sval + addend
                        end = sdata.index(0, pos) + 1
                        lit = sdata[pos:end]
                        target_va = pools[True, w, lit]
                        label = lit[:-1].decode("utf-8", "replace")
                    elif ".cst" in sec_name:
                        w = int(sec_name.split(".cst")[1])
                        sdata = obj.data(shndx)
                        pos = sval + addend
                        lit = sdata[pos:pos + w]
                        target_va = pools[False, w, lit]
                        label = f"{sec_name}:{lit.hex()}"
                elif sname in sym_to_va:
                    target_va = sym_to_va[sname] + addend
                R.require(target_va is not None, f"unresolved data relocation in {u}:{obj.names[i]} off={off:#x} sym={sname!r}")
                R.require(slot_va not in preds or preds[slot_va][0] == target_va, f"conflict at {slot_va:#x}")
                preds[slot_va] = (target_va, grp, u, label)

    got_sec = node.secs[".got"]
    got_lo, got_hi = got_sec["address"], got_sec["address"] + got_sec["size"]
    for (u, i), va in sorted(placed.items()):
        obj = objects[u]
        for off, rtype, (sname, _sinfo, _shndx, _sval), addend in obj.relocations(i):
            if rtype not in GOT_TYPES:
                continue
            disp, = struct.unpack("<i", node.read(".text", va + off, 4))
            slot_va = va + off + disp - addend
            if not (got_lo <= slot_va < got_hi and slot_va % 8 == 0):
                continue
            if sname in sym_to_va:
                target_va = sym_to_va[sname]
                R.require(slot_va not in preds or preds[slot_va][0] == target_va, f"conflict at {slot_va:#x}")
                preds[slot_va] = (target_va, ".got", u, sname)

    # Read .rela.dyn ONLY now to locate record VAs and verify all 24 bytes!
    rel = node.relative()
    taken = existing_rela_slots()
    rows_out = []
    for slot_va, (target_va, grp, unit, label) in sorted(preds.items()):
        R.require(slot_va in rel, f"predicted slot {slot_va:#x} absent from .rela.dyn")
        rec_va, node_rec = rel[slot_va]
        R.require(rec_va not in taken, f"predicted record {rec_va:#x} already covered")
        want = struct.pack("<QQq", slot_va, 8, target_va)
        R.require(want == node_rec, f"mismatch at slot {slot_va:#x}: pred={target_va:#x}")
        rows_out.append((rec_va, slot_va, target_va, grp, unit, label))

    rows_out.sort(key=lambda r: r[0])
    return rows_out, {
        "target_sha256": R.TARGET,
        "inputs_fingerprint_sha256": fingerprint,
        "anchors": anchor_info,
        "data_rel_ro_records": sum(1 for r in rows_out if r[3] == ".data.rel.ro"),
        "data_records": sum(1 for r in rows_out if r[3] == ".data"),
        "got_records": sum(1 for r in rows_out if r[3] == ".got"),
        "total_records": len(rows_out),
        "total_bytes": len(rows_out) * 24,
    }


def materialize(node, rows_out):
    rel = node.relative()
    tsv_lines = ["record_va\tslot_va\ttarget_va\tgroup\tunit\tsymbol_or_literal"]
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
            "id": f"node115-rela-dyn-jemalloc-{cur_start:x}",
            "target": "node115",
            "component": "foundation",
            "dependency": "native-libraries",
            "section": ".rela.dyn",
            "address": cur_start,
            "size": size,
            "target_body_sha256": sha(chunk),
            "source_kind": "RELATIVE records forward-predicted from GCC 13.3 tikv-jemalloc-sys 0.6.1+5.3.0 source link (data anchors from code operands, zero .rela.dyn input)",
            "label": f"{cur_count} RELATIVE records of jemalloc .data.rel.ro, .data and .got slots",
            "boundary_basis": "Consecutive complete Elf64_Rela records forward-predicted from jemalloc source link",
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

    for rec_va, slot_va, target_va, grp, unit, label in rows_out:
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
        tsv_lines.append(f"{rec_va:#x}\t{slot_va:#x}\t{target_va:#x}\t{grp}\t{unit}\t{safe_label}")
    flush()
    return "\n".join(tsv_lines) + "\n", bytes(rela_buf), windows


def check(node):
    lines = (HERE / "relocations.tsv").read_text().splitlines()[1:]
    rows = []
    for line in lines:
        rec_s, slot_s, tgt_s, grp, unit, label = line.split("\t", 5)
        rows.append((int(rec_s, 16), int(slot_s, 16), int(tgt_s, 16), grp, unit, label))
    taken = existing_rela_slots()
    for r in rows:
        R.require(r[0] not in taken, f"overlaps existing shard at {r[0]:#x}")
    _tsv, blob, windows = materialize(node, rows)
    R.require(blob == (HERE / "rela.bin").read_bytes(), "rela.bin differs")
    shard_doc = json.loads((ROOT / SHARD).read_text())
    R.require(shard_doc["data_windows"] == windows, "shard differs")
    print(f"CHECK PASS: {len(rows)} jemalloc .rela.dyn records ({len(blob):,d} B) across {len(windows)} windows verified against node #115")


def self_test(node):
    lines = (HERE / "relocations.tsv").read_text().splitlines()[1:]
    rows = []
    for line in lines:
        rec_s, slot_s, tgt_s, grp, unit, label = line.split("\t", 5)
        rows.append((int(rec_s, 16), int(slot_s, 16), int(tgt_s, 16), grp, unit, label))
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
    ap.add_argument("--jemalloc-dir", type=Path)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    node = R.Node()
    if args.jemalloc_dir:
        rows, summary = build(node, args.jemalloc_dir)
        tsv, blob, windows = materialize(node, rows)
        summary["windows"] = len(windows)
        (HERE / "relocations.tsv").write_text(tsv)
        (HERE / "rela.bin").write_bytes(blob)
        (HERE / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        shard_doc = {"schema_version": 1, "windows": [], "data_windows": windows}
        (ROOT / SHARD).write_text(json.dumps(shard_doc, indent=2) + "\n")
        print(json.dumps(summary, indent=2))
    elif args.check:
        check(node)
    elif args.self_test:
        self_test(node)
    else:
        ap.print_help()
        sys.exit(2)


if __name__ == "__main__":
    main()
