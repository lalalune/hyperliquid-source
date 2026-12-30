#!/usr/bin/env python3
"""RE-015 #3921 node #115: verify the 229 compiled info-api closure data objects (10,101 B, pure stdlib).

Static parsing only; never executes artifacts/node/115/hl-node.
Usage:
  python3 -B verify.py --check       verify committed records.json + src.rs + data.bin + shard
  python3 -B verify.py --self-test   --check plus 8 fail-closed negative controls
  python3 -B verify.py --rebuild     recompile src.rs offline with rustc 1.95.0 and verify data.bin bit-for-bit
"""
import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/data-windows/agy-infoapi-closure-data.json"
RUSTC_DEFAULT = "/Users/nubs/.rustup/toolchains/1.95.0-aarch64-apple-darwin/bin/rustc"


def _strict_object_pairs_214_2134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_elf_sections(raw: bytes) -> tuple[dict, list]:
    e_shoff, = struct.unpack_from("<Q", raw, 40)
    e_shent, e_shnum, e_shstr = struct.unpack_from("<HHH", raw, 58)
    shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstr * e_shent + 24)[0]
    secs = {}
    sec_list = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shent
        no, stype, _flags, va, fo, sz, sh_link, sh_info = struct.unpack_from("<IIQQQQII", raw, o)
        nm = raw[shstr_off + no : raw.index(b"\0", shstr_off + no)].decode("ascii", "replace")
        d = dict(index=i, name=nm, type=stype, address=va, offset=fo, size=sz, link=sh_link, info=sh_info)
        secs[nm] = d
        sec_list.append(d)
    return secs, sec_list


def parse_node(root: Path):
    raw = (root / TARGET_REL).read_bytes()
    check(sha256_bytes(raw) == TARGET_SHA256, "target SHA-256 mismatch")
    secs, _ = parse_elf_sections(raw)
    rela_dyn = {}
    rd = secs[".rela.dyn"]
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, pos)
        rela_dyn[r_off] = (r_info & 0xFFFFFFFF, r_add)
    return raw, secs, rela_dyn


def audit_src_hygiene(src_text: str) -> None:
    check("#![forbid(unsafe_code)]" in src_text, "src.rs missing #![forbid(unsafe_code)]")
    for forbidden in ("asm!", "global_asm!", "include_bytes!", "unsafe "):
        check(forbidden not in src_text, f"src.rs contains forbidden construct {forbidden!r}")


def verify_all(
    root: Path = ROOT,
    *,
    flip_idx=None,
    bad_addend_idx=None,
    drop_reloc_idx=None,
    bad_jt_idx=None,
    tamper_src=False,
):
    raw, secs, rela_dyn = parse_node(root)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_214_2134)
    data_bin = (HERE / "data.bin").read_bytes()
    src_bytes = (HERE / "src.rs").read_bytes()
    src_text = src_bytes.decode("utf-8")
    if tamper_src:
        src_text = src_text.replace("#![forbid(unsafe_code)]", "// removed")
    audit_src_hygiene(src_text)
    check(sha256_bytes(src_bytes) == doc["src_rs_sha256"], "src_rs_sha256 mismatch")

    shard = json.loads((root / SHARD_REL).read_text(encoding="utf-8"))
    recs = doc["records"]
    wins = shard["data_windows"]
    wins_by_id = {w["id"]: w for w in wins}
    check(doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    check(len(recs) == 229 and len(wins) == 223, f"expected 229 records / 223 shard windows, got {len(recs)}/{len(wins)}")
    check(len(data_bin) == doc["total_bytes"] and sha256_bytes(data_bin) == doc["data_bin_sha256"], "data.bin mismatch")

    new_spans = []
    reloc_slots = 0
    for idx, rec in enumerate(recs):
        va, sz, sec_nm = int(rec["address"]), int(rec["size"]), rec["section"]
        all_ptr = bool(rec.get("all_pointer_table"))
        w = wins_by_id.get(rec["id"])
        if all_ptr:
            check(w is None, f"all-pointer table {rec['id']} should not be in data-windows shard")
        else:
            check(w is not None, f"missing shard window for {rec['id']}")
            check(
                w["id"] == rec["id"] and int(w["address"]) == va and int(w["size"]) == sz and w["section"] == sec_nm,
                f"shard/record mismatch at {idx}",
            )
            if rec.get("relocations"):
                check(
                    w["relocations"] == {"path": "research/work-items/RE-015-node115-agy-infoapi-data-closure/records.json", "pointer": ["records", idx, "relocations"]},
                    f"bad shard relocations pointer at {idx}: {w['relocations']}",
                )
            else:
                check(w["relocations"] is None, f"unexpected shard relocations at {idx}")
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + sz]
        src = bytearray(data_bin[rec["data_offset"] : rec["data_offset"] + sz])
        if flip_idx == idx:
            src[0] ^= 1
        check(sha256_bytes(tgt) == rec["target_body_sha256"], f"target sha mismatch {va:#x}")
        check(sha256_bytes(bytes(src)) == rec["source_body_sha256"], f"source sha mismatch {va:#x}")
        if w is not None:
            check(w["target_body_sha256"] == rec["target_body_sha256"], f"shard target sha mismatch {va:#x}")
            check(w["source"]["body_sha256"] == rec["source_body_sha256"], f"shard source sha mismatch {va:#x}")

        relocs = list(rec["relocations"] or [])
        if drop_reloc_idx == idx:
            relocs = relocs[:-1]
        if bad_addend_idx == idx and relocs:
            relocs = [dict(relocs[0], addend=relocs[0]["addend"] + 1)] + relocs[1:]

        if sec_nm in (".data.rel.ro", ".data"):
            check(len(relocs) > 0, f"missing relocations for {sec_nm} {va:#x}")
            mask = set()
            for r in relocs:
                ro, rw, rk, ra = r["offset"], r["width"], r["kind"], r["addend"]
                check(rw == 8 and rk == 8 and ro % 8 == 0 and 0 <= ro and ro + 8 <= sz, f"bad reloc {va:#x}+{ro}")
                check(bytes(src[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in source {va:#x}+{ro}")
                check(bytes(tgt[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in target {va:#x}+{ro}")
                check(rela_dyn.get(va + ro) == (8, ra), f".rela.dyn mismatch at {va+ro:#x}")
                mask.update(range(ro, ro + 8))
                reloc_slots += 1
            for k in range(sz):
                if k not in mask:
                    check(src[k] == tgt[k], f"non-reloc byte diff at {va:#x}+{k}")
            for p in range(va, va + sz, 8):
                if p in rela_dyn:
                    check((p - va) in mask, f"unrecorded .rela.dyn slot at {p:#x}")
        else:
            check(bytes(src) == tgt, f"raw byte diff at {va:#x}")
            if "jump_table_block_offsets" in rec:
                fn_va = int(rec["referencing_function"], 0)
                joffs = list(rec["jump_table_block_offsets"])
                if bad_jt_idx == idx:
                    joffs[0] += 1
                check(len(joffs) * 4 == sz, f"jt count mismatch at {va:#x}")
                for k, bo in enumerate(joffs):
                    nv, = struct.unpack_from("<i", tgt, k * 4)
                    check(fn_va + bo - va == nv, f"jt entry mismatch at {va:#x}+{k*4}")
        new_spans.append((va, va + sz))

    # Verify 0 internal overlaps and 0 overlaps with ALL wired data windows in research/data-windows.json + shards!
    dw = json.loads((root / "research/data-windows.json").read_text(encoding="utf-8"))
    if SHARD_REL in dw.get("shards", []):
        check(
            dw.get("evidence_sha256", {}).get(SHARD_REL) == sha256_bytes((root / SHARD_REL).read_bytes()),
            "wired shard sha256 mismatch in research/data-windows.json",
        )
    other_spans = []
    for w in dw.get("data_windows", []):
        if w.get("target") in (None, "node115"):
            s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
            other_spans.append((s, s + int(w["size"])))
    for sp in dw.get("shards", []):
        rel = sp["path"] if isinstance(sp, dict) else sp
        if rel == SHARD_REL:
            continue
        if not rel.startswith("research/"):
            rel = f"research/{rel}"
        sd = json.loads((root / rel).read_text(encoding="utf-8"))
        for w in sd.get("data_windows", []) + sd.get("windows", []):
            if w.get("target") in (None, "node115") and "address" in w and "size" in w:
                s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
                other_spans.append((s, s + int(w["size"])))
    new_spans.sort()
    for i in range(1, len(new_spans)):
        check(new_spans[i][0] >= new_spans[i - 1][1], f"internal overlap {new_spans[i-1]} vs {new_spans[i]}")
    for ns, ne in new_spans:
        for os_, oe in other_spans:
            if ns < oe and os_ < ne:
                raise ValueError(f"FAIL: overlap with existing data window [{ns:#x},{ne:#x}) vs [{os_:#x},{oe:#x})")
    return len(recs), len(data_bin), reloc_slots


def verify_rebuild(root: Path = ROOT) -> None:
    rustc = RUSTC_DEFAULT if Path(RUSTC_DEFAULT).is_file() else "rustc"
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    committed = (HERE / "data.bin").read_bytes()
    with tempfile.TemporaryDirectory(prefix="agy-infoapi-data-") as td:
        obj_p = Path(td) / "compiled.o"
        subprocess.run(
            [
                rustc,
                "--edition=2021",
                "--crate-type=lib",
                "--target=x86_64-unknown-linux-gnu",
                "-C", "opt-level=3",
                "-C", "relocation-model=pic",
                "--emit=obj",
                "-o", str(obj_p),
                str(HERE / "src.rs"),
            ],
            check=True,
        )
        ob = obj_p.read_bytes()
        secs, sec_list = parse_elf_sections(ob)
        symtab = secs[".symtab"]
        strtab = sec_list[symtab["link"]]
        sb = ob[strtab["offset"] : strtab["offset"] + strtab["size"]]
        syms = {}
        for off in range(symtab["offset"], symtab["offset"] + symtab["size"], 24):
            st_name, _st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", ob, off)
            nm = sb[st_name : sb.index(b"\0", st_name)].decode("utf-8", "replace")
            if st_shndx != 0 and st_shndx < len(sec_list) and nm:
                sc = sec_list[st_shndx]
                syms[nm] = ob[sc["offset"] + st_value : sc["offset"] + st_value + st_size]
        rebuilt = bytearray()
        for rec in doc["records"]:
            csym = rec["compiled_symbol"]
            sz = rec["size"]
            if csym == "FMT_POST_ONLY":
                want = committed[rec["data_offset"] : rec["data_offset"] + sz]
                hit = None
                for sc in sec_list:
                    if sc["name"].startswith(".rodata") and sc["size"] == sz:
                        cand = ob[sc["offset"] : sc["offset"] + sz]
                        if cand == want:
                            hit = cand
                            break
                check(hit is not None, "rebuilt FMT_POST_ONLY .rodata section not found")
                rebuilt.extend(hit)
            else:
                needle = f"{len(csym)}{csym}"
                hits = [v for k, v in syms.items() if needle in k]
                check(len(hits) == 1 and len(hits[0]) == sz, f"rebuilt symbol mismatch for {csym}")
                rebuilt.extend(hits[0])
        check(bytes(rebuilt) == committed, "rebuilt data.bin != committed data.bin")
        print(f"REBUILD PASS: rustc 1.95.0 reproduced all {len(doc['records'])} objects ({len(committed)} B) bit-for-bit")


def self_test(root: Path = ROOT) -> None:
    n, nb, nrel = verify_all(root)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    recs = doc["records"]
    str_i = next(i for i, r in enumerate(recs) if r["section"] == ".rodata" and "jump_table_block_offsets" not in r)
    jt_i = next(i for i, r in enumerate(recs) if "jump_table_block_offsets" in r)
    rel_i = next(i for i, r in enumerate(recs) if r["section"] == ".data.rel.ro")
    dat_i = next(i for i, r in enumerate(recs) if r["section"] == ".data")
    controls = [
        ("flip_rodata_string", dict(flip_idx=str_i)),
        ("flip_rodata_jump_table", dict(flip_idx=jt_i)),
        ("bad_jump_table_offset", dict(bad_jt_idx=jt_i)),
        ("flip_relro_byte", dict(flip_idx=rel_i)),
        ("bad_rela_dyn_addend", dict(bad_addend_idx=rel_i)),
        ("drop_relro_reloc", dict(drop_reloc_idx=rel_i)),
        ("flip_data_lazylock_byte", dict(flip_idx=dat_i)),
        ("tamper_src_hygiene", dict(tamper_src=True)),
    ]
    rejected = 0
    for name, kw in controls:
        try:
            verify_all(root, **kw)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} was NOT rejected!")
    print(f"SELF-TEST PASS: {n} data objects ({nb} B raw-equal, {nrel} .rela.dyn slots audited, 0 overlaps, {rejected}/{len(controls)} controls rejected)")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    if args.rebuild:
        verify_rebuild()
    if args.self_test:
        self_test()
    elif not args.rebuild:
        n, nb, nrel = verify_all()
        print(f"CHECK PASS: {n} data objects ({nb} B raw-equal, {nrel} .rela.dyn slots audited, 0 overlaps)")


if __name__ == "__main__":
    main()
