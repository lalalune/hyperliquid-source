#!/usr/bin/env python3
"""Verify the matched MultiSigPayload buffered-content reader (0x20f00b0) against node #115.

  verify.py                    check committed bodies.bin, records.json, relocations, unwind, callers, and all 4,166 byte flips
  verify.py --objects DIR      also verify post-ThinLTO objects in DIR against node #115 and committed files
  verify.py --objects DIR --write   rewrite bodies.bin and records.json from DIR
  verify.py --rebuild          run build.sh twice in fresh directories (determinism) and verify against committed files
  verify.py --controls         also run structural, relocation, rodata, unwind, LFS, and historical 70-byte open-reader controls

Static analysis only: artifacts/node/115/hl-node is read as data and never executed; nothing built is run.
"""
import argparse
import copy
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

TARGET = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x20F00B0
END = 0x20F128A
SIZE = END - START  # 4570
PARENT_VA = 0x2109050
EXPECTED_CALLERS = [0x2109697, 0x2109E11]
USER_VA = 0x21224D0
SIGNER_VA = 0x2122E30
USER_OFFSETS = (0x560, 0x797)
SIGNER_OFFSETS = (0x4F3, 0x8D2)
JT_OFFSET = 0x1A7
JT_VA = 0x5DFF48
EXPECTED_JT_ARMS = [436, 1601, 1601, 651, 1601, 1601, 1601, 1601, 1601, 1601, 1601, 729, 520, 591, 573]
EXPECTED_UNWIND_DIGEST = "0461f5b59f566021"
EXPECTED_FDE_BYTES = 84
EXPECTED_LSDA_BYTES = 213

R_64, R_PC32, R_PLT32, R_GOTPCREL = 1, 2, 4, 9
GOT_KINDS = (9, 41, 42)
SUPPORTED_KINDS = (R_PC32, R_PLT32, 9, 41, 42)
LFS_PREFIX = b"version https://git-lfs.github.com/spec/v1"


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Target:
    def __init__(self, data: bytes | None = None):
        if data is None:
            data = (ROOT / TARGET).read_bytes()
        if data.startswith(LFS_PREFIX):
            raise RuntimeError("target artifact is an unmaterialized Git LFS pointer stub")
        if sha(data) != TARGET_SHA:
            raise RuntimeError("target digest mismatch")
        self.data = data
        self.secs = [s for s in sections(self.data) if s["address"]]
        self.sec_map = {s["name"]: s for s in sections(self.data)}
        _, fdes = eh_frame_records(self.data)
        self.fde = {f["start"]: f["end"] for f in fdes}
        self.got_imports = self._load_got_imports()
        self.unwind = uc.Image(self.data, uc.TARGET_NAMES)

    def _load_got_imports(self):
        rela = self.sec_map[".rela.dyn"]
        dynsym = self.sec_map[".dynsym"]
        dynstr = self.sec_map[".dynstr"]
        dstr = self.data[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]
        out = {}
        for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", self.data, off)
            rtype = info & 0xFFFFFFFF
            if rtype == 8:
                out[slot] = ("RELATIVE", addend)
            else:
                sym_idx = info >> 32
                st_name = struct.unpack_from("<I", self.data, dynsym["offset"] + sym_idx * 24)[0]
                end = dstr.index(0, st_name)
                out[slot] = ("SYMBOL", dstr[st_name:end].decode("ascii"))
        return out

    def at(self, va: int, size: int):
        for s in self.secs:
            if s["address"] <= va and va + size <= s["address"] + s["size"]:
                o = s["offset"] + va - s["address"]
                return s["name"], self.data[o : o + size]
        return None, b""

    def body(self, va: int) -> bytes:
        return self.at(va, self.fde[va] - va)[1]

    def operand(self, at: int) -> int:
        sec, raw = self.at(at, 4)
        if sec is None or len(raw) != 4:
            raise RuntimeError(f"cannot read 4-byte operand at {at:#x}")
        return at + 4 + struct.unpack("<i", raw)[0]


def parse_object(path: Path):
    """Parse one ELF relocatable object in pure stdlib Python."""
    b = path.read_bytes()
    if b[:4] != b"\x7fELF":
        return {}, {}
    shoff = struct.unpack_from("<Q", b, 40)[0]
    size, count, names = struct.unpack_from("<HHH", b, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + i * size) for i in range(count)]

    def text(base, off):
        return b[base + off : b.index(0, base + off)].decode()

    tabs = [s for s in secs if s[1] == 2]
    if not tabs:
        return {}, {}
    strs = secs[tabs[0][6]][4]
    syms = [struct.unpack_from("<IBBHQQ", b, tabs[0][4] + 24 * i) for i in range(tabs[0][5] // 24)]
    relas = {s[7]: s for s in secs if s[1] == 4}

    rodata_syms = {}
    for idx, y in enumerate(syms):
        shndx = y[3]
        if shndx == 0 or shndx >= len(secs):
            continue
        sec = secs[shndx]
        sname = text(secs[names][4], sec[0])
        if not sname.startswith(".rodata"):
            continue
        sym_name = text(strs, y[0]) if y[0] else sname
        sec_bytes = b[sec[4] : sec[4] + sec[5]]
        jt_arms = None
        if shndx in relas:
            r = relas[shndx]
            arms = []
            for o in range(r[4], r[4] + r[5], 24):
                roff, rinfo, radd = struct.unpack_from("<QQq", b, o)
                if (rinfo & 0xFFFFFFFF) == R_PC32:
                    arms.append(radd - roff)
            if arms:
                jt_arms = arms
        rodata_syms[sym_name] = (sec_bytes, y[4], y[5], jt_arms)

    funcs = {}
    for i, s in enumerate(secs):
        sec_name = text(secs[names][4], s[0])
        if not sec_name.startswith(".text"):
            continue
        rels = []
        if i in relas:
            r = relas[i]
            for o in range(r[4], r[4] + r[5], 24):
                off, info, add = struct.unpack_from("<QQq", b, o)
                sym = syms[info >> 32]
                name = text(strs, sym[0]) if sym[0] else text(secs[names][4], secs[sym[3]][0])
                name_clean = name.removeprefix(".text.")
                rels.append((off, info & 0xFFFFFFFF, add, name_clean, name))
        for y in syms:
            if y[3] == i and (y[1] & 15) == 2 and y[5]:
                lo, hi = y[4], y[4] + y[5]
                fname = text(strs, y[0])
                funcs[fname] = (
                    b[s[4] + lo : s[4] + hi],
                    [
                        {
                            "offset": o - lo,
                            "width": 8 if t == R_64 else 4,
                            "kind": t,
                            "addend": a,
                            "symbol": n,
                            "_raw_symbol": raw_n,
                        }
                        for o, t, a, n, raw_n in rels
                        if lo <= o < hi
                    ],
                    path,
                )
    return funcs, rodata_syms


def load_objects(folder: Path):
    funcs, rodata_syms = {}, {}
    for p in sorted(Path(folder).glob("*.rcgu.o")):
        f, r = parse_object(p)
        for k, v in f.items():
            funcs.setdefault(k, v)
        for k, v in r.items():
            rodata_syms.setdefault(k, v)
    if not funcs:
        raise RuntimeError(f"no .rcgu.o functions found in {folder}")
    return funcs, rodata_syms


def extract_frame(obj_path: Path, sym_name: str, literal: int):
    """Extract raw compiled CIE/FDE/LSDA + relocations from the compiled ELF object."""
    obj = uc.Object(obj_path.read_bytes())
    matches = [r for r in obj.functions() if sym_name in r[0]]
    if len(matches) != 1:
        raise RuntimeError(f"expected 1 unwind function for {sym_name}, found {len(matches)}")
    _, shndx, offset, size = matches[0]
    if size != SIZE:
        raise RuntimeError(f"unwind function size {size} != {SIZE}")
    frame_obj = obj.frame(shndx, offset)
    if frame_obj is None:
        raise RuntimeError(f"missing unwind frame for {sym_name}")
    section, pos, end, (cie_blob, cie), cie_at = obj._sites[shndx, offset]

    def rels(sec, lo, hi):
        return sorted(
            [at - lo, kind, obj.symbol(sym), add]
            for at, (kind, sym, add) in obj.relocations(sec).items()
            if lo <= at < hi
        )

    row = {
        "start": START,
        "symbol": sym_name,
        "literal": literal,
        "fde": obj.section(section)[pos:end].hex(),
        "fde_relocations": rels(section, pos, end),
        "cie": cie_blob.hex(),
        "cie_relocations": rels(section, cie_at, cie_at + len(cie_blob)),
        "lsda": None,
        "lsda_relocations": [],
    }
    pointer = obj.relocations(section).get(pos + 17) if cie["lsda_encoding"] is not None else None
    if pointer:
        table, at = obj.place(pointer)
        lsda_size = len(obj.frame(shndx, offset)["lsda"])
        row["lsda"] = obj.section(table)[at : at + lsda_size].hex()
        row["lsda_relocations"] = rels(table, at, at + lsda_size)
    return row, obj, shndx, offset


def run_object_eh_controls(obj_path: Path, sym_name: str, target: Target):
    """Direct .eh_frame FDE and LSDA mutation controls on the compiled ELF object itself."""
    raw = obj_path.read_bytes()
    obj = uc.Object(raw)
    (_, shndx, offset, _), = [r for r in obj.functions() if sym_name in r[0]]
    node_frame = target.unwind.frame(START)
    if uc.cause(obj.frame(shndx, offset), node_frame) != "equal":
        raise RuntimeError("unmodified compiled object failed unwind equality")

    # 1. Corrupt FDE CFA byte for the exact FDE matching shndx/offset
    eh_sec, fde_pos, fde_end, (_, cie), _ = obj._sites[shndx, offset]
    eh_off = obj.sh[eh_sec][4]
    bad_fde = bytearray(raw)
    # Flip a non-padding CFA opcode byte inside the FDE instructions (past the 16-byte header + LSDA pointer)
    cfa_flip_at = eh_off + fde_pos + 24
    bad_fde[cfa_flip_at] ^= 1
    bad_obj = uc.Object(bytes(bad_fde))
    if uc.cause(bad_obj.frame(shndx, offset), node_frame) == "equal":
        raise RuntimeError("object-level FDE CFA corruption was accepted")

    # 2. Corrupt LSDA byte for the exact LSDA referenced by this FDE
    pointer = obj.relocations(eh_sec).get(fde_pos + 17)
    if pointer is None:
        raise RuntimeError("expected LSDA pointer relocation on FDE")
    lsda_sec, lsda_at = obj.place(pointer)
    lsda_off = obj.sh[lsda_sec][4]
    bad_lsda = bytearray(raw)
    bad_lsda[lsda_off + lsda_at + 10] ^= 1
    bad_obj2 = uc.Object(bytes(bad_lsda))
    if uc.cause(bad_obj2.frame(shndx, offset), node_frame) == "equal":
        raise RuntimeError("object-level LSDA corruption was accepted")

    # 3. Also invoke tools/unwind_compare_115.py CLI directly on the object
    proc = subprocess.run(
        [sys.executable, "-B", str(ROOT / "tools/unwind_compare_115.py"), str(obj_path), sym_name, hex(START)],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or "result equal" not in proc.stdout:
        raise RuntimeError(f"unwind_compare_115.py failed (rc={proc.returncode}): {proc.stdout}\n{proc.stderr}")


def find_target_symbol(built):
    matches = [
        (name, body, rels, path)
        for name, (body, rels, path) in built.items()
        if "deserialize_struct" in name and len(body) == SIZE
    ]
    found = []
    for name, body, rels, path in matches:
        # Must reference MultiSigPayload field visitor or multiSigUser
        if any("MultiSigPayload" in r["symbol"] for r in rels):
            found.append((name, body, rels, path))
    if len(found) != 1:
        raise RuntimeError(f"expected 1 4,570-byte MultiSigPayload deserialize_struct symbol, found {len(found)}")
    return found[0]


def equal_helper(target: Target, va: int, body: bytes, rels) -> bool:
    if target.fde.get(va) != va + len(body):
        return False
    clean_rels = [{k: r[k] for k in ("offset", "width", "kind", "addend")} for r in rels]
    return compare(body, target.body(va), clean_rels)["relocation_qualified"]


def build_records(target: Target, built, rodata_syms):
    sym_name, body, rels, obj_path = find_target_symbol(built)
    if target.fde.get(START) != END:
        raise RuntimeError(f"target FDE extent at {START:#x} is {target.fde.get(START)}, expected {END:#x}")
    rows = []
    for r in sorted(rels, key=lambda x: x["offset"]):
        if r["kind"] not in SUPPORTED_KINDS or r["width"] != 4:
            raise RuntimeError(f"unsupported relocation at +{r['offset']}: kind={r['kind']} width={r['width']}")
        off = r["offset"]
        if body[off : off + 4] != b"\x00\x00\x00\x00":
            raise RuntimeError(f"non-zero unlinked relocation bytes at +{off}")
        dest = target.operand(START + off)
        sec, _ = target.at(dest, 1)
        row = {k: r[k] for k in ("offset", "width", "kind", "addend", "symbol")}
        row.update(destination=dest, section=sec)

        if r["kind"] == R_PLT32 and sec == ".plt":
            row["plt"] = True
        elif r["kind"] == R_PLT32:
            if dest not in target.fde:
                raise RuntimeError(f"+{off}: PLT32 target {dest:#x} is not an FDE start")
            row["callee_bytes"] = target.fde[dest] - dest
            if r["symbol"] in built:
                cb, cr, _ = built[r["symbol"]]
                row["compiled_bytes"] = len(cb)
                row["callee_equal"] = equal_helper(target, dest, cb, cr)
        elif r["kind"] in GOT_KINDS and sec == ".got":
            slot_info = target.got_imports.get(dest)
            if slot_info is None:
                raise RuntimeError(f"+{off}: GOT slot {dest:#x} has no .rela.dyn entry")
            kind_tag, val = slot_info
            if kind_tag == "SYMBOL":
                if val != r["symbol"]:
                    raise RuntimeError(f"+{off}: GOT symbol {val} != {r['symbol']}")
                row["got_import"] = val
            else:
                row["got_target"] = val
                if val in target.fde:
                    row["callee_bytes"] = target.fde[val] - val
                    if r["symbol"] in built:
                        cb, cr, _ = built[r["symbol"]]
                        row["compiled_bytes"] = len(cb)
                        row["callee_equal"] = equal_helper(target, val, cb, cr)
        elif r["kind"] == R_PC32 and sec == ".text":
            if dest not in target.fde:
                raise RuntimeError(f"+{off}: PC32 .text target {dest:#x} is not an FDE start")
            row["callee_bytes"] = target.fde[dest] - dest
            if r["symbol"] in built:
                cb, cr, _ = built[r["symbol"]]
                row["compiled_bytes"] = len(cb)
                row["callee_equal"] = equal_helper(target, dest, cb, cr)
        elif r["kind"] == R_PC32 and sec == ".rodata":
            raw_sym = r["_raw_symbol"]
            if raw_sym in rodata_syms:
                sbytes, sval, ssz, jt_arms = rodata_syms[raw_sym]
                if jt_arms is not None:
                    row["jump_table_arms"] = jt_arms
                else:
                    start_pos = sval + r["addend"] + 4
                    end_pos = sval + ssz if ssz else len(sbytes)
                    if 0 <= start_pos < end_pos <= len(sbytes):
                        payload = sbytes[start_pos:end_pos]
                        row["rodata_hex"] = payload.hex()
        elif r["kind"] == R_PC32 and sec == ".data.rel.ro":
            row["data_section_only"] = True
        else:
            raise RuntimeError(f"+{off}: unexpected relocation kind={r['kind']} section={sec}")
        rows.append(row)

    cmp = compare(body, target.body(START), rows)
    if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
        raise RuntimeError(
            f"{START:#x}: {len(cmp['non_relocation_difference_offsets'])} non-relocation bytes differ"
        )

    frame_row, _, _, _ = extract_frame(obj_path, sym_name, cmp["non_relocation_bytes"])
    compiled_f = ur.compiled_frame(frame_row)
    node_f = target.unwind.frame(START)
    unwind_res = uc.cause(compiled_f, node_f)
    if unwind_res != "equal":
        raise RuntimeError(f"unwind comparison failed: {unwind_res}")
    fde_bytes, lsda_bytes = ur.frame_sizes(compiled_f)
    unwind_digest = ur.frame_digest(compiled_f)

    rec = {
        "id": "node115-i3912-multisig-payload-20f00b0",
        "label": (
            "action-wire: serde::private::de::content::ContentDeserializer::<serde_json::Error>"
            "::deserialize_struct for MultiSigPayload (multiSigUser: User, outerSigner: Address, "
            "action: Box<Action>); complete FDE, 101 ELF relocations, and equal CIE/FDE/LSDA "
            "(0x20f00b0)"
        ),
        "component": "action-wire",
        "dependency": None,
        "start": START,
        "end": END,
        "symbol": sym_name,
        "source_offset": 0,
        "source_body_sha256": sha(body),
        "target_body_sha256": sha(target.body(START)),
        "raw_equal_bytes": cmp["raw_equal_bytes"],
        "relocation_bytes": cmp["relocation_bytes"],
        "non_relocation_bytes": cmp["non_relocation_bytes"],
        "equal_non_relocation_bytes": cmp["equal_non_relocation_bytes"],
        "non_relocation_difference_offsets": cmp["non_relocation_difference_offsets"],
        "parent_va": PARENT_VA,
        "parent_callers": EXPECTED_CALLERS,
        "unwind": {
            "result": unwind_res,
            "record": unwind_digest,
            "fde_bytes": fde_bytes,
            "lsda_bytes": lsda_bytes,
            "frame": frame_row,
        },
        "relocations": rows,
    }
    doc = {"target_sha256": TARGET_SHA, "bodies_sha256": sha(body), "records": [rec]}
    return doc, body, obj_path, sym_name


def check_inbound_callers(target: Target, parent_va: int, callers):
    if parent_va not in target.fde:
        raise RuntimeError(f"parent {parent_va:#x} is not an FDE start")
    parent_end = target.fde[parent_va]
    if list(callers) != EXPECTED_CALLERS:
        raise RuntimeError(f"unexpected parent callers list: {callers}")
    for site in callers:
        if not (parent_va <= site and site + 5 <= parent_end):
            raise RuntimeError(f"caller {site:#x} outside parent FDE {parent_va:#x}..{parent_end:#x}")
        sec, insn = target.at(site, 5)
        if sec != ".text" or insn[0] != 0xE8:
            raise RuntimeError(f"caller {site:#x} is not a direct rel32 call (0xe8)")
        dest = site + 5 + struct.unpack_from("<i", insn, 1)[0]
        if dest != START:
            raise RuntimeError(f"caller {site:#x} calls {dest:#x}, expected {START:#x}")


def verify(target: Target, doc, blob: bytes, check_all_flips: bool = False) -> int:
    if doc["target_sha256"] != TARGET_SHA:
        raise RuntimeError("record target digest mismatch")
    if sha(blob) != doc["bodies_sha256"]:
        raise RuntimeError("bodies.bin digest mismatch")
    if len(doc["records"]) != 1:
        raise RuntimeError(f"expected 1 record, got {len(doc['records'])}")
    rec = doc["records"][0]
    va, end = rec["start"], rec["end"]
    size = end - va
    if (va, end) != (START, END) or size != SIZE:
        raise RuntimeError(f"extent {va:#x}..{end:#x} != {START:#x}..{END:#x}")
    if target.fde.get(va) != end:
        raise RuntimeError(f"target FDE extent at {va:#x} differs")
    if len(blob) != size or rec["source_offset"] != 0:
        raise RuntimeError(f"bodies.bin size {len(blob)} != {size}")
    body = blob[rec["source_offset"] : rec["source_offset"] + size]
    if sha(body) != rec["source_body_sha256"]:
        raise RuntimeError("source body digest mismatch")
    target_body = target.body(va)
    if sha(target_body) != rec["target_body_sha256"]:
        raise RuntimeError("target body digest mismatch")

    rels = rec["relocations"]
    if len(rels) != 101:
        raise RuntimeError(f"expected 101 relocations, got {len(rels)}")
    cmp = compare(body, target_body, rels)
    if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
        raise RuntimeError(f"non-relocation bytes differ: {len(cmp['non_relocation_difference_offsets'])}")
    if rec["non_relocation_difference_offsets"]:
        raise RuntimeError("record claims non-empty diffs")
    if cmp["raw_equal_bytes"] != rec["raw_equal_bytes"]:
        raise RuntimeError("raw-equal byte count mismatch")
    if cmp["non_relocation_bytes"] != rec["non_relocation_bytes"] or cmp["non_relocation_bytes"] != 4166:
        raise RuntimeError("non-relocation byte count mismatch")
    if cmp["relocation_bytes"] != 404:
        raise RuntimeError("relocation byte count mismatch")

    check_inbound_callers(target, rec["parent_va"], rec["parent_callers"])

    # Verify full compiled unwind record against node #115
    uw = rec["unwind"]
    frame_row = uw["frame"]
    if frame_row["start"] != START or frame_row["symbol"] != rec["symbol"] or frame_row["literal"] != 4166:
        raise RuntimeError("unwind frame metadata mismatch")
    compiled_f = ur.compiled_frame(frame_row)
    node_f = target.unwind.frame(START)
    if uc.cause(compiled_f, node_f) != "equal" or uw["result"] != "equal":
        raise RuntimeError(f"unwind does not match node #115: {uc.cause(compiled_f, node_f)}")
    fde_bytes, lsda_bytes = ur.frame_sizes(compiled_f)
    digest_16 = ur.frame_digest(compiled_f)
    if (fde_bytes, lsda_bytes, digest_16) != (EXPECTED_FDE_BYTES, EXPECTED_LSDA_BYTES, EXPECTED_UNWIND_DIGEST):
        raise RuntimeError(f"unwind metrics {(fde_bytes, lsda_bytes, digest_16)} unexpected")
    if (uw["fde_bytes"], uw["lsda_bytes"], uw["record"]) != (fde_bytes, lsda_bytes, digest_16):
        raise RuntimeError("stored unwind summary disagrees with parsed compiled frame")

    # Verify every single one of the 101 relocations
    sym_to_dest = {}
    got_sym_to_slot = {}
    by_offset = {}
    jt_checked = False
    rodata_payloads = set()

    for r in rels:
        off = r["offset"]
        if r["width"] != 4 or r["kind"] not in SUPPORTED_KINDS:
            raise RuntimeError(f"unsupported relocation at +{off}")
        if body[off : off + 4] != b"\x00\x00\x00\x00":
            raise RuntimeError(f"unlinked relocation bytes at +{off} are non-zero")
        dest = r["destination"]
        if target.operand(va + off) != dest:
            raise RuntimeError(f"destination mismatch at +{off}: {dest:#x}")
        sec, _ = target.at(dest, 1)
        if sec != r["section"]:
            raise RuntimeError(f"section mismatch at +{off}: {sec} != {r['section']}")
        by_offset[off] = r

        if r["kind"] == R_PLT32 and r.get("plt"):
            if sec != ".plt" or r["symbol"] != "_Unwind_Resume":
                raise RuntimeError(f"unexpected PLT target at +{off}")
        elif r["kind"] == R_PLT32:
            if target.fde.get(dest) != dest + r["callee_bytes"]:
                raise RuntimeError(f"callee extent mismatch at +{off} ({dest:#x})")
            if sym_to_dest.setdefault(r["symbol"], dest) != dest:
                raise RuntimeError(f"symbol {r['symbol']} maps to two destinations")
        elif r["kind"] in GOT_KINDS:
            if sec != ".got":
                raise RuntimeError(f"GOT relocation at +{off} does not target .got")
            if got_sym_to_slot.setdefault(r["symbol"], dest) != dest:
                raise RuntimeError(f"GOT slot for {r['symbol']} changed at +{off}")
            slot_info = target.got_imports.get(dest)
            if slot_info is None:
                raise RuntimeError(f"missing .rela.dyn entry for GOT slot {dest:#x}")
            if "got_import" in r:
                if slot_info != ("SYMBOL", r["got_import"]):
                    raise RuntimeError(f"GOT import mismatch at {dest:#x}")
            elif "got_target" in r:
                if slot_info != ("RELATIVE", r["got_target"]):
                    raise RuntimeError(f"GOT relative target mismatch at {dest:#x}")
                if "callee_bytes" in r and target.fde.get(r["got_target"]) != r["got_target"] + r["callee_bytes"]:
                    raise RuntimeError(f"GOT callee extent mismatch at {dest:#x}")
            else:
                raise RuntimeError(f"GOT record at +{off} missing got_import/got_target")
        elif r["kind"] == R_PC32 and sec == ".text":
            if target.fde.get(dest) != dest + r["callee_bytes"]:
                raise RuntimeError(f"PC32 .text callee mismatch at +{off}")
        elif r["kind"] == R_PC32 and sec == ".rodata":
            if "jump_table_arms" in r:
                if off != JT_OFFSET or dest != JT_VA:
                    raise RuntimeError(f"unexpected jump table location +{off} -> {dest:#x}")
                arms = r["jump_table_arms"]
                if arms != EXPECTED_JT_ARMS:
                    raise RuntimeError(f"jump table arms mismatch: {arms}")
                jt_sec, jt_raw = target.at(dest, 4 * len(arms))
                if jt_sec != ".rodata" or len(jt_raw) != 4 * len(arms):
                    raise RuntimeError("cannot read target jump table")
                node_arms = [dest + v - START for v in struct.unpack_from(f"<{len(arms)}i", jt_raw, 0)]
                if node_arms != arms:
                    raise RuntimeError(f"node jump table {node_arms} != compiled {arms}")
                jt_checked = True
            elif "rodata_hex" in r:
                payload = bytes.fromhex(r["rodata_hex"])
                rsec, actual = target.at(dest, len(payload))
                if rsec != ".rodata" or actual != payload:
                    raise RuntimeError(f".rodata literal mismatch at +{off} ({dest:#x})")
                rodata_payloads.add(payload)
            else:
                raise RuntimeError(f".rodata relocation at +{off} missing verified payload")
        elif r["kind"] == R_PC32 and sec == ".data.rel.ro":
            if not r.get("data_section_only"):
                raise RuntimeError(f".data.rel.ro relocation at +{off} missing data_section_only flag")
        else:
            raise RuntimeError(f"unexpected relocation at +{off}")

    if not jt_checked:
        raise RuntimeError("jump table at +0x1a7 was not verified")
    for required_text in (
        b"multiSigUser",
        b"outerSigner",
        b"action",
        b"MapAccess::next_value called before next_key",
    ):
        if required_text not in rodata_payloads:
            raise RuntimeError(f"required .rodata string missing: {required_text!r}")

    # Distinct User (multiSigUser) vs Address (outerSigner) helpers!
    user_syms = {by_offset[o]["symbol"] for o in USER_OFFSETS}
    signer_syms = {by_offset[o]["symbol"] for o in SIGNER_OFFSETS}
    user_dests = {by_offset[o]["destination"] for o in USER_OFFSETS}
    signer_dests = {by_offset[o]["destination"] for o in SIGNER_OFFSETS}
    if len(user_syms) != 1 or len(signer_syms) != 1 or user_syms == signer_syms:
        raise RuntimeError("multiSigUser and outerSigner must bind to two distinct deserialize_newtype_struct symbols")
    if user_dests != {USER_VA} or signer_dests != {SIGNER_VA}:
        raise RuntimeError(f"address decoder targets mismatch: user={user_dests}, signer={signer_dests}")

    total_flips = 0
    if check_all_flips:
        masked = {r["offset"] + k for r in rels for k in range(r["width"])}
        for i in range(size):
            if i in masked:
                continue
            bad = bytearray(target_body)
            bad[i] ^= 1
            if compare(body, bytes(bad), rels)["relocation_qualified"]:
                raise RuntimeError(f"flipped non-relocation byte {i} was accepted")
            total_flips += 1
    return total_flips


def build_into(out_dir: Path):
    run = subprocess.run(
        ["bash", str(PACKET / "build.sh"), str(out_dir)],
        capture_output=True,
        text=True,
    )
    if run.returncode:
        raise RuntimeError(f"build.sh failed (rc={run.returncode}):\n{run.stderr[-3000:]}\n{run.stdout[-1500:]}")
    return load_objects(out_dir / "objects")


def run_controls(target: Target, doc, blob: bytes):
    def expect_reject(name, d, b, t=target):
        try:
            verify(t, d, b, check_all_flips=False)
        except (RuntimeError, ValueError) as exc:
            print(f"control rejected: {name}: {exc}")
        else:
            raise SystemExit(f"control ACCEPTED: {name}")

    # 0. Git LFS pointer stub rejected by Target()
    try:
        Target(b"version https://git-lfs.github.com/spec/v1\noid sha256:0000\nsize 100\n")
    except RuntimeError as exc:
        print(f"control rejected: git lfs stub: {exc}")
    else:
        raise SystemExit("control ACCEPTED: git lfs stub")

    def flip_body(d, b):
        b[16] ^= 1
        d["bodies_sha256"] = sha(bytes(b))
        d["records"][0]["source_body_sha256"] = sha(bytes(b))

    def truncate_body(d, b):
        del b[-1]
        d["bodies_sha256"] = sha(bytes(b))
        d["records"][0]["end"] -= 1
        d["records"][0]["source_body_sha256"] = sha(bytes(b))

    def extend_extent(d, b):
        d["records"][0]["end"] += 1

    def flat_address_model(d, b):
        signer_sym = next(r["symbol"] for r in d["records"][0]["relocations"] if r["offset"] == SIGNER_OFFSETS[0])
        for r in d["records"][0]["relocations"]:
            if r["offset"] in USER_OFFSETS:
                r["symbol"] = signer_sym

    def bad_rodata(d, b):
        row = next(r for r in d["records"][0]["relocations"] if r.get("rodata_hex") == b"multiSigUser".hex())
        row["rodata_hex"] = b"multiSigUseX".hex()

    def bad_jt(d, b):
        row = next(r for r in d["records"][0]["relocations"] if "jump_table_arms" in r)
        row["jump_table_arms"][0] += 1

    def corrupt_frame_hex(key, idx=-1):
        def _mut(d, b):
            raw = bytearray.fromhex(d["records"][0]["unwind"]["frame"][key])
            raw[idx] ^= 1
            d["records"][0]["unwind"]["frame"][key] = raw.hex()

        return _mut

    def first_rel(d, pred):
        return next(r for r in d["records"][0]["relocations"] if pred(r))

    cases = [
        ("flipped body byte", flip_body),
        ("truncated -1B body", truncate_body),
        ("extended +1B extent", extend_extent),
        ("wrong target digest", lambda d, b: d.update(target_sha256="0" * 64)),
        ("shifted start VA", lambda d, b: d["records"][0].update(start=START + 16)),
        ("dropped relocation", lambda d, b: d["records"][0]["relocations"].pop()),
        ("bad relocation width", lambda d, b: d["records"][0]["relocations"][0].update(width=8)),
        ("bad relocation kind", lambda d, b: d["records"][0]["relocations"][0].update(kind=1)),
        ("shifted relocation offset", lambda d, b: d["records"][0]["relocations"][0].update(offset=0)),
        ("wrong PLT32 callee", lambda d, b: first_rel(d, lambda r: r["kind"] == R_PLT32 and not r.get("plt")).update(destination=START)),
        ("wrong callee size", lambda d, b: first_rel(d, lambda r: "callee_bytes" in r).update(callee_bytes=1)),
        ("flat address model", flat_address_model),
        ("wrong GOT import", lambda d, b: first_rel(d, lambda r: "got_import" in r).update(got_import="wrong_sym")),
        ("wrong GOT relative target", lambda d, b: first_rel(d, lambda r: "got_target" in r).update(got_target=START)),
        ("mutated .rodata string", bad_rodata),
        ("mutated jump table arm", bad_jt),
        ("wrong parent caller site", lambda d, b: d["records"][0].update(parent_callers=[PARENT_VA, EXPECTED_CALLERS[1]])),
        ("corrupted CIE", corrupt_frame_hex("cie")),
        ("corrupted FDE", corrupt_frame_hex("fde")),
        ("corrupted LSDA", corrupt_frame_hex("lsda", 10)),
    ]
    for name, mut in cases:
        d, b = copy.deepcopy(doc), bytearray(blob)
        mut(d, b)
        expect_reject(name, d, bytes(b))

    # Historical open-reader control: RE-010-node115-action-wire-open-readers (70 fixed bytes differ, LSDA differs)
    old_pkt = ROOT / "research/work-items/RE-010-node115-action-wire-open-readers"
    if (old_pkt / "cases.json").is_file() and (old_pkt / "bodies.bin").is_file():
        old_cases = json.loads((old_pkt / "cases.json").read_text())
        old_blob = (old_pkt / "bodies.bin").read_bytes()
        offset = 0
        old_body = None
        for c in old_cases:
            sz = c["bytes"] if "bytes" in c else (c["end"] - c["start"])
            if c.get("key") == "multisig" or c.get("start") in (START, hex(START)):
                old_body = old_blob[offset : offset + sz]
                break
            offset += sz
        if old_body is None or len(old_body) != SIZE:
            raise RuntimeError("could not locate historical 0x20f00b0 open-reader body")
        d = copy.deepcopy(doc)
        d["bodies_sha256"] = sha(old_body)
        d["records"][0]["source_body_sha256"] = sha(old_body)
        expect_reject("historical 70-byte open-reader candidate", d, old_body)


def resolved_record(doc):
    """Compare across build roots after checking the actual ELF objects.

    Keep symbol identity within a build, even for anonymous constants. The
    local numbers and crate hashes change with Cargo's build path.
    """
    result = copy.deepcopy(doc)
    rec, = result["records"]
    frame = rec["unwind"]["frame"]
    name = rec["symbol"]
    code, table = frame["fde_relocations"]
    if frame["symbol"] != name or code != [8, 2, name, 0]:
        raise ValueError("FDE does not reference this reader")
    if table != [17, 2, table[2], 0] or not re.fullmatch(r"GCC_except_table[0-9]+", table[2]):
        raise ValueError("FDE LSDA reference")
    fde = bytes.fromhex(frame["fde"])
    back = int.from_bytes(fde[4:8], "little")
    if back < len(bytes.fromhex(frame["cie"])) + 4 or back % 4:
        raise ValueError("invalid CIE displacement")
    # The ELF reader already followed this pointer to the compared CIE.
    frame["fde"] = (fde[:4] + bytes(4) + fde[8:]).hex()
    table[2] = "GCC_except_table"
    ids = {}

    def local(symbol):
        stem = re.sub(r"\.llvm\.[0-9]+$", "", symbol)
        stem = re.sub(r"17h[0-9a-f]{16}E$", "", stem)
        stem = re.sub(r"anon\.[0-9a-f]{32}\.[0-9]+$", "anon", stem)
        return [stem, ids.setdefault(symbol, len(ids))]

    rec["symbol"] = frame["symbol"] = code[2] = local(name)
    for field in rec["relocations"]:
        field["symbol"] = local(field["symbol"])
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--objects", type=Path, help="verify post-ThinLTO objects from build.sh")
    ap.add_argument("--write", action="store_true", help="write bodies.bin and records.json from --objects")
    ap.add_argument("--rebuild", action="store_true", help="run build.sh twice in fresh dirs (determinism) and verify")
    ap.add_argument("--controls", action="store_true", help="run structural, unwind, and historical negative controls")
    args = ap.parse_args()

    target = Target()
    print(f"Linux x86-64 node #115 {TARGET_SHA} {START:#x}..{END:#x} ({SIZE} B)")

    if args.objects:
        built, rodata_syms = load_objects(args.objects.resolve())
        doc, blob, obj_path, sym_name = build_records(target, built, rodata_syms)
        run_object_eh_controls(obj_path, sym_name, target)
        doc_bytes = (json.dumps(doc, indent=1) + "\n").encode()
        if args.write:
            (PACKET / "bodies.bin").write_bytes(blob)
            (PACKET / "records.json").write_bytes(doc_bytes)
        if (PACKET / "bodies.bin").read_bytes() != blob or resolved_record(json.loads((PACKET / "records.json").read_bytes())) != resolved_record(doc):
            raise SystemExit("objects do not match committed bodies.bin / records.json")
        print(f"objects: verified 1 window ({len(blob)} B, sha256={sha(blob)}) and object-level .eh_frame/LSDA controls")

    if args.rebuild:
        with tempfile.TemporaryDirectory(prefix="hl_ms20f_a_") as d1, tempfile.TemporaryDirectory(prefix="hl_ms20f_b_") as d2:
            b1, r1 = build_into(Path(d1) / "build")
            b2, r2 = build_into(Path(d2) / "build")
            doc1, blob1, obj1, sym1 = build_records(target, b1, r1)
            doc2, blob2, obj2, sym2 = build_records(target, b2, r2)
            if blob1 != blob2 or doc1 != doc2:
                raise SystemExit("non-deterministic rebuild between two independent fresh directories")
            run_object_eh_controls(obj1, sym1, target)
            run_object_eh_controls(obj2, sym2, target)
            if args.write:
                (PACKET / "bodies.bin").write_bytes(blob1)
                (PACKET / "records.json").write_bytes((json.dumps(doc1, indent=1) + "\n").encode())
            if (PACKET / "bodies.bin").read_bytes() != blob1:
                raise SystemExit("rebuild bodies.bin differs from committed bodies.bin")
            if resolved_record(json.loads((PACKET / "records.json").read_bytes())) != resolved_record(doc1):
                raise SystemExit("rebuild records.json differs from committed records.json")
            print(
                f"rebuild: 2 independent clean offline builds identical "
                f"(sha256={sha(blob1)}, unwind_compare_115=equal, object .eh_frame/LSDA controls rejected)"
            )

    doc = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_213_2104)
    blob = (PACKET / "bodies.bin").read_bytes()
    flips = verify(target, doc, blob, check_all_flips=True)
    if args.controls:
        run_controls(target, doc, blob)

    rec = doc["records"][0]
    uw = rec["unwind"]
    print(
        f"{rec['component']}: 1 window, {SIZE} B, raw={rec['raw_equal_bytes']}/{SIZE}, "
        f"non-reloc={rec['equal_non_relocation_bytes']}/{rec['non_relocation_bytes']}, "
        f"relocs={len(rec['relocations'])} ({rec['relocation_bytes']} B), diffs=0, "
        f"unwind={uw['result']} ({uw['record']}, FDE={uw['fde_bytes']} B, LSDA={uw['lsda_bytes']} B), "
        f"{flips} exhaustive byte flips rejected"
    )
    # Summarize callee reproduction honestly
    callees = {}
    for r in rec["relocations"]:
        if "callee_equal" in r:
            va = r.get("got_target", r["destination"])
            callees[va] = (r["callee_equal"], r["compiled_bytes"], r["callee_bytes"], r["symbol"])
    matched = sum(1 for eq, _, _, _ in callees.values() if eq)
    print(f"directly referenced built callees: {matched}/{len(callees)} equal outside relocations")
    for va, (eq, csz, tsz, sym) in sorted(callees.items()):
        if not eq:
            print(f"  callee extent diff: {va:#x} compiled={csz} B vs #115={tsz} B ({sym})")


if __name__ == "__main__":
    main()
