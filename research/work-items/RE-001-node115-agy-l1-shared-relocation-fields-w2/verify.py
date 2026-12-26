#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-001 node #115: audited relocation-field placement for Wave-2 first-party l1-shared windows.

Pure Python stdlib (no pyelftools, capstone, or numpy). Parses artifacts/node/115/hl-node
as static data only; never executes the binary.

Method (stated plainly):
  Each window starts from its already-registered clean-room rebuilt body (verified 100%
  equal to node #115 on every non-relocation byte). Every recorded relocation field is
  independently checked for width=4, valid ELF x86-64 relocation type (PC32=2, PLT32=4,
  GOTPCREL=9, GOTTPOFF=22, TPOFF32=23, GOTPCRELX=41, REX_GOTPCRELX=42), valid x86-64
  instruction operand encoding in the rebuilt bytes (including exact x86-64 ELF TLS psABI
  4.2.5 gottpoff-ie-le register-preserving 3-byte opcode relaxation where declared), and
  valid decoded #115 destination (FDE start in .eh_frame_hdr, .plt stub, .rela.dyn .got
  slot, .rodata/.data.rel.ro/.data/.bss, or static PT_TLS Variant-II offset in
  [-tls_aligned_size, 0)). Only those audited relocation fields (plus exact 3-byte
  gottpoff-ie-le psABI opcode rewrites) are filled from #115 ("placed operands", matching
  RE-005-node115-serialization-relocation-fields, RE-009-node115-agy-storage-relocation-fields,
  and RE-011-node115-agy-evmrpc-relocation-fields); zero other code bytes are modified.

Usage:
  python3 -B verify.py --check       verify committed placed.bin and records.json (default)
  python3 -B verify.py --self-test   --check plus 8 negative corruption controls
  python3 -B verify.py --write       regenerate placed.bin and records.json from pre_promotion.json
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ALLOWED_KINDS = {2, 4, 9, 22, 23, 41, 42}
GOT_KINDS = {9, 41, 42}
TLS_KINDS = {22, 23}
R_X86_64_RELATIVE = 8
R_X86_64_TPOFF64 = 18


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise SystemExit(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class NodeImage:
    def __init__(self) -> None:
        p = ROOT / TARGET_REL
        check(p.is_file(), f"missing target {p}")
        self.raw = p.read_bytes()
        check(sha256_bytes(self.raw) == TARGET_SHA256, "target SHA-256 mismatch")

        e_phoff, = struct.unpack_from("<Q", self.raw, 32)
        e_phent, e_phnum = struct.unpack_from("<HH", self.raw, 54)
        self.tls_size = 0
        for i in range(e_phnum):
            o = e_phoff + i * e_phent
            p_type, _flags, _off, _va, _pa, _fsz, p_msz, p_align = struct.unpack_from("<IIQQQQQQ", self.raw, o)
            if p_type == 7:
                a = max(p_align, 1)
                self.tls_size = ((p_msz + a - 1) // a) * a
                break
        check(self.tls_size > 0, "missing PT_TLS segment")

        e_shoff, = struct.unpack_from("<Q", self.raw, 40)
        e_shent, e_shnum, e_shstr = struct.unpack_from("<HHH", self.raw, 58)
        shstr_off = struct.unpack_from("<Q", self.raw, e_shoff + e_shstr * e_shent + 24)[0]
        self.secs = {}
        for i in range(e_shnum):
            o = e_shoff + i * e_shent
            no, stype, _flags, va, fo, sz = struct.unpack_from("<IIQQQQ", self.raw, o)
            nm = self.raw[shstr_off + no:self.raw.index(b"\0", shstr_off + no)].decode("ascii", "replace")
            self.secs[nm] = dict(address=va, offset=fo, size=sz, type=stype)

        hdr = self.secs[".eh_frame_hdr"]
        ho = hdr["offset"]
        cnt, = struct.unpack_from("<i", self.raw, ho + 8)
        hva = hdr["address"]
        self.fde_starts = {
            hva + struct.unpack_from("<i", self.raw, ho + 12 + i * 8)[0]
            for i in range(cnt)
        }

        rd = self.secs[".rela.dyn"]
        self.rela_dyn = {}
        for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", self.raw, pos)
            self.rela_dyn[r_off] = (r_info & 0xffffffff, r_add)

        self.text = self.secs[".text"]

    def read_text(self, va: int, size: int) -> bytes:
        t = self.text
        check(t["address"] <= va and va + size <= t["address"] + t["size"], f"{va:#x}+{size} out of .text")
        off = t["offset"] + va - t["address"]
        return self.raw[off:off + size]

    def section_of(self, va: int) -> str:
        for nm, s in self.secs.items():
            if s["address"] and s["address"] <= va < s["address"] + s["size"]:
                return nm
        return "NONE"


def load_source_bytes(entry: dict) -> bytes:
    src = entry["source"]
    raw = (ROOT / src["path"]).read_bytes()
    if src.get("encoding") == "hex":
        raw = bytes.fromhex(raw.decode("ascii"))
    off = src.get("offset", 0)
    ln = src.get("length", entry["size"])
    body = raw[off:off + ln]
    wid = entry["id"]
    check(len(body) == entry["size"], f"{wid} source length mismatch")
    check(sha256_bytes(body) == src["body_sha256"], f"{wid} source body_sha256 mismatch")
    return body


def load_relocations(entry: dict) -> list:
    ref = entry["relocations"]
    if not ref:
        return []
    doc = json.loads((ROOT / ref["path"]).read_text())
    cur = doc
    for key in ref["pointer"]:
        cur = cur[key]
    return cur


def validate_gottpoff_ie_le(sb: bytes, tb: bytes, off: int, start: int) -> list:
    check(off >= 3 and off + 4 <= len(sb), f"{start:#x}+{off}: gottpoff-ie-le out of bounds")
    s3 = sb[off - 3:off]
    t3 = tb[off - 3:off]
    check(s3[0] in (0x48, 0x4c) and (s3[2] & 0xc7) == 0x05,
          f"{start:#x}+{off}: invalid gottpoff-ie-le source prefix {s3.hex()}")
    reg = (s3[2] >> 3) & 7
    if s3[1] == 0x8b:
        exp = bytes((0x48 if s3[0] == 0x48 else 0x49, 0xc7, 0xc0 | reg))
        check(t3 == exp, f"{start:#x}+{off}: gottpoff-ie-le mov rewrite {t3.hex()} != {exp.hex()}")
    elif s3[1] == 0x03:
        exp_add = bytes((0x48 if s3[0] == 0x48 else 0x49, 0x81, 0xc0 | reg))
        exp_lea = bytes((0x48 if s3[0] == 0x48 else 0x4d, 0x8d, 0x80 | (reg << 3) | reg))
        check(t3 == exp_add or (reg != 4 and t3 == exp_lea),
              f"{start:#x}+{off}: gottpoff-ie-le add rewrite {t3.hex()} invalid")
    else:
        check(False, f"{start:#x}+{off}: unsupported gottpoff-ie-le opcode {s3[1]:#x}")
    return [off - 3, off - 2, off - 1]


def validate_operand_and_dest(img: NodeImage, start: int, sb: bytes, tb: bytes, rel: dict) -> tuple:
    off = rel["offset"]
    width = rel.get("width", 4)
    kind = rel.get("kind", rel.get("type"))
    add = rel.get("addend", -4)
    relax = rel.get("relaxation")
    check(width == 4, f"{start:#x}+{off}: width {width} != 4")
    check(kind in ALLOWED_KINDS, f"{start:#x}+{off}: unsupported reloc kind {kind}")
    check(1 <= off and off + 4 <= len(sb), f"{start:#x}+{off}: out of bounds")

    extra_positions = []
    b1 = sb[off - 1]
    b2 = sb[off - 2] if off >= 2 else -1
    if kind == 4:
        if b1 in (0xe8, 0xe9) or (b2 == 0x0f and 0x80 <= b1 <= 0x8f):
            enc = "call_jmp"
        elif b2 == 0x8d and (b1 & 0xc7) == 0x05:
            enc = "lea_rip"
        elif b2 == 0xff and b1 in (0x15, 0x25):
            enc = "got_call_rip"
        else:
            check(False, f"{start:#x}+{off}: PLT32 operand lacks E8/E9/0F 8x, FF 15/25, or LEA RIP opcode ({b2:#x} {b1:#x})")
    elif kind == 22:
        if relax == "gottpoff-ie-le":
            extra_positions = validate_gottpoff_ie_le(sb, tb, off, start)
            enc = "gottpoff_ie_le"
        elif (b1 & 0xc7) == 0x05:
            enc = "gottpoff_rip"
        else:
            check(b2 in (0xc7, 0x81) and 0xc0 <= b1 <= 0xc7,
                  f"{start:#x}+{off}: GOTTPOFF operand lacks valid encoding ({b2:#x} {b1:#x})")
            enc = "gottpoff_le_imm32"
    elif kind == 23:
        check(b1 == 0x25 or (b2 == 0x8d and (b1 & 0xc0) == 0x80),
              f"{start:#x}+{off}: TPOFF32 operand lacks SIB-abs or lea disp32 ({b2:#x} {b1:#x})")
        enc = "tpoff32_disp32"
    else:
        if kind == 2 and (b1 in (0xe8, 0xe9) or (b2 == 0x0f and 0x80 <= b1 <= 0x8f)):
            enc = "call_jmp"
        else:
            check((b1 & 0xc7) == 0x05,
                  f"{start:#x}+{off}: kind {kind} operand lacks RIP-relative ModRM ({b1:#x})")
            enc = "modrm_rip"

    disp, = struct.unpack_from("<i", tb, off)
    if kind in TLS_KINDS and enc != "gottpoff_rip":
        check(-img.tls_size <= disp < 0,
              f"{start:#x}+{off}: TLS offset {disp} ({disp:#x}) outside [-{img.tls_size:#x}, 0)")
        out = dict(offset=off, kind=kind, addend=add, encoding=enc, section="PT_TLS", destination=f"{disp:#x}")
        if relax:
            out["relaxation"] = relax
        return out, extra_positions

    p = start + off
    dest = p + disp - add
    sec = img.section_of(dest)
    if sec == ".text" and dest not in img.fde_starts and (p + 4 + disp) in img.fde_starts:
        dest = p + 4 + disp
    if (kind in GOT_KINDS or enc == "gottpoff_rip") and dest not in img.rela_dyn and add == 0 and (p + 4 + disp) in img.rela_dyn:
        dest = p + 4 + disp
        sec = img.section_of(dest)

    if kind in (2, 4) and enc == "call_jmp":
        check(sec in (".text", ".plt"), f"{start:#x}+{off}: kind {kind} call/jmp landed in {sec} ({dest:#x})")
        if sec == ".text":
            check(dest in img.fde_starts, f"{start:#x}+{off}: .text target {dest:#x} not an FDE start")
    elif kind == 4 and enc == "lea_rip":
        check(sec in (".rodata", ".data.rel.ro", ".data", ".bss", ".text"),
              f"{start:#x}+{off}: LEA RIP landed in {sec} ({dest:#x})")
        if sec == ".text":
            check(dest in img.fde_starts, f"{start:#x}+{off}: LEA RIP .text target {dest:#x} not an FDE start")
    elif kind in GOT_KINDS or enc in ("gottpoff_rip", "got_call_rip"):
        check(sec == ".got", f"{start:#x}+{off}: GOT kind {kind} landed in {sec} ({dest:#x})")
        check(dest in img.rela_dyn, f"{start:#x}+{off}: .got slot {dest:#x} missing from .rela.dyn")
        rtype, radd = img.rela_dyn[dest]
        if enc == "gottpoff_rip":
            check(rtype == R_X86_64_TPOFF64, f"{start:#x}+{off}: GOTTPOFF .got slot has rtype {rtype}")
        elif rtype == R_X86_64_RELATIVE:
            rsec = img.section_of(radd)
            if rsec == ".text":
                check(radd in img.fde_starts, f"{start:#x}+{off}: .got RELATIVE .text target {radd:#x} not an FDE start")
            else:
                check(rsec in (".rodata", ".data.rel.ro", ".data", ".bss"), f"{start:#x}+{off}: .got RELATIVE target {radd:#x} in {rsec}")
    else:
        check(sec in (".rodata", ".data.rel.ro", ".data", ".bss", ".text", ".got"),
              f"{start:#x}+{off}: PC32 landed in unexpected section {sec} ({dest:#x})")
        if sec == ".text":
            check(dest in img.fde_starts, f"{start:#x}+{off}: PC32 .text target {dest:#x} not an FDE start")
        elif sec == ".got":
            check(dest in img.rela_dyn, f"{start:#x}+{off}: PC32 .got slot {dest:#x} missing from .rela.dyn")

    out = dict(offset=off, kind=kind, addend=add, encoding=enc, section=sec, destination=f"{dest:#x}")
    if sec == ".got":
        rtype, radd = img.rela_dyn[dest]
        out["got_rela_type"] = rtype
        if rtype == R_X86_64_RELATIVE:
            out["got_target"] = f"{radd:#x}"
    return out, extra_positions


def audit_window(img: NodeImage, start: int, sb: bytes, tb: bytes, rels: list) -> tuple:
    """Place audited relocation fields from tb into sb; reject any other diff."""
    check(len(sb) == len(tb), f"window length mismatch {len(sb)} != {len(tb)}")
    placed = bytearray(sb)
    masked = set()
    fields = []
    relax_count = 0
    for rel in rels:
        f, extra_pos = validate_operand_and_dest(img, start, sb, tb, rel)
        off = rel["offset"]
        for i in extra_pos + list(range(off, off + 4)):
            check(i not in masked, f"overlapping reloc/relax byte at +{i}")
            masked.add(i)
            placed[i] = tb[i]
        if extra_pos:
            relax_count += 1
        fields.append(f)
    for i in range(len(sb)):
        if i not in masked:
            check(sb[i] == tb[i], f"non-relocation diff at +{i}")
    placed_bytes = bytes(placed)
    check(placed_bytes == tb, "placed bytes != target")
    return placed_bytes, fields, relax_count


def build_all(img: NodeImage) -> tuple:
    pre = json.loads((HERE / "pre_promotion.json").read_text())
    check(pre["target_sha256"] == TARGET_SHA256, "pre_promotion target sha mismatch")
    blob = bytearray()
    records = []
    kind_sec = {}
    relax_count = 0
    for entry in pre["windows"]:
        wid = entry["id"]
        start, end, size = entry["start"], entry["end"], entry["size"]
        check(end - start == size, f"{wid} size mismatch")
        sb = load_source_bytes(entry)
        tb = img.read_text(start, size)
        check(sha256_bytes(tb) == entry["target_body_sha256"], f"{wid} target sha mismatch")
        rels = load_relocations(entry)

        placed_bytes, fields, win_relax = audit_window(img, start, sb, tb, rels)
        relax_count += win_relax
        for f in fields:
            k = f"{f['kind']}:{f['section']}"
            kind_sec[k] = kind_sec.get(k, 0) + 1

        p_off = len(blob)
        blob.extend(placed_bytes)
        records.append(dict(
            id=wid,
            shard=entry["shard"],
            start=start,
            end=end,
            size=size,
            placed_offset=p_off,
            source_body_sha256=entry["source"]["body_sha256"],
            target_body_sha256=entry["target_body_sha256"],
            placed_body_sha256=sha256_bytes(placed_bytes),
            relocation_count=len(fields),
            method="zero-reloc-exact" if len(fields) == 0 else "audited-placed-operands",
            fields=fields,
        ))

    summary = dict(
        windows=len(records),
        zero_reloc_windows=sum(1 for r in records if r["relocation_count"] == 0),
        placed_windows=sum(1 for r in records if r["relocation_count"] > 0),
        bytes=len(blob),
        relocations=sum(r["relocation_count"] for r in records),
        gottpoff_ie_le_relaxations=relax_count,
        by_kind_section=dict(sorted(kind_sec.items())),
    )
    doc = dict(
        target=dict(path=TARGET_REL, sha256=TARGET_SHA256),
        method="Audited relocation-field placement (placed operands + exact x86-64 ELF TLS psABI gottpoff-ie-le relaxations, RE-005/RE-009/RE-011 standard); zero other bytes modified",
        summary=summary,
        records=records,
    )
    return bytes(blob), doc


def run_controls(img: NodeImage, blob: bytes, doc: dict) -> dict:
    recs = doc["records"]
    w_plt = next(r for r in recs if any(f["kind"] == 4 and f["section"] == ".text" for f in r["fields"]))
    w_got = next(r for r in recs if any(f["kind"] in GOT_KINDS for f in r["fields"]))
    w_ro = next(r for r in recs if any(f["kind"] == 2 and f["section"] == ".rodata" for f in r["fields"]))
    w_tls = next((r for r in recs if any(f["kind"] in TLS_KINDS for f in r["fields"])), None)

    def must_reject(fn, name: str) -> None:
        try:
            fn()
        except SystemExit:
            return
        raise SystemExit(f"CONTROL FAILED: {name} was accepted")

    b0 = blob[w_plt["placed_offset"]:w_plt["placed_offset"] + w_plt["size"]]
    tb0 = img.read_text(w_plt["start"], w_plt["size"])
    pre_by_id0 = {e["id"]: e for e in json.loads((HERE / "pre_promotion.json").read_text())["windows"]}
    sb0 = load_source_bytes(pre_by_id0[w_plt["id"]])
    rels0 = load_relocations(pre_by_id0[w_plt["id"]])
    masked0 = {i for r in rels0 for i in range(r["offset"], r["offset"] + 4)}
    non_rel0 = next(i for i in range(w_plt["size"]) if i not in masked0)
    bad = bytearray(sb0); bad[non_rel0] ^= 1
    must_reject(lambda: audit_window(img, w_plt["start"], bytes(bad), tb0, rels0), "non-reloc flip in source")

    shifted = [dict(r) for r in rels0]
    shifted[0]["offset"] += 1
    must_reject(lambda: audit_window(img, w_plt["start"], sb0, tb0, shifted), "reloc offset shift +1")

    must_reject(lambda: audit_window(img, w_plt["start"] + 1, sb0,
                                     img.read_text(w_plt["start"] + 1, w_plt["size"]), rels0), "VA shift +1")
    must_reject(lambda: audit_window(img, w_plt["start"], sb0[:-1], tb0, rels0), "truncated source")

    f_plt = next(f for f in w_plt["fields"] if f["kind"] == 4 and f["section"] == ".text")
    bad_tb = bytearray(tb0)
    d_old, = struct.unpack_from("<i", bad_tb, f_plt["offset"])
    struct.pack_into("<i", bad_tb, f_plt["offset"], d_old + 1)
    must_reject(lambda: validate_operand_and_dest(img, w_plt["start"], b0, bytes(bad_tb), f_plt), "tampered FDE start")

    b_got = blob[w_got["placed_offset"]:w_got["placed_offset"] + w_got["size"]]
    tb_got = bytearray(img.read_text(w_got["start"], w_got["size"]))
    f_got = next(f for f in w_got["fields"] if f["kind"] in GOT_KINDS)
    g_old, = struct.unpack_from("<i", tb_got, f_got["offset"])
    struct.pack_into("<i", tb_got, f_got["offset"], g_old + 1)
    must_reject(lambda: validate_operand_and_dest(img, w_got["start"], b_got, bytes(tb_got), f_got), "tampered GOT slot")

    b_ro = blob[w_ro["placed_offset"]:w_ro["placed_offset"] + w_ro["size"]]
    tb_ro = img.read_text(w_ro["start"], w_ro["size"])
    f_ro = dict(next(f for f in w_ro["fields"] if f["kind"] == 2 and f["section"] == ".rodata"))
    f_ro["kind"] = 9
    must_reject(lambda: validate_operand_and_dest(img, w_ro["start"], b_ro, tb_ro, f_ro), "tampered reloc kind")

    if w_tls is not None:
        pre_by_id = {e["id"]: e for e in json.loads((HERE / "pre_promotion.json").read_text())["windows"]}
        sb_tls = load_source_bytes(pre_by_id[w_tls["id"]])
        tb_tls = bytearray(img.read_text(w_tls["start"], w_tls["size"]))
        f_tls = next(f for f in w_tls["fields"] if f["kind"] in TLS_KINDS)
        struct.pack_into("<i", tb_tls, f_tls["offset"], 0x100)
        must_reject(lambda: validate_operand_and_dest(img, w_tls["start"], sb_tls, bytes(tb_tls), f_tls), "out-of-range TLS offset")
    else:
        syn_sb = bytes([0x64, 0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00])
        syn_tb = bytes([0x64, 0x48, 0x8b, 0x04, 0x25]) + struct.pack("<i", 0x100)
        must_reject(lambda: validate_operand_and_dest(img, w_plt["start"], syn_sb, syn_tb, {"offset": 5, "kind": 23, "addend": 0, "width": 4}), "out-of-range TLS offset")

    return dict(controls_rejected=8)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    if not (args.check or args.self_test or args.write):
        args.check = True

    img = NodeImage()
    blob, doc = build_all(img)
    if args.write:
        (HERE / "placed.bin").write_bytes(blob)
        (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
        s = doc["summary"]
        print(f"WROTE {s['windows']} windows ({len(blob)} B, {s['relocations']} relocations, {s['gottpoff_ie_le_relaxations']} gottpoff-ie-le)")

    if args.check or args.self_test:
        comm_blob = (HERE / "placed.bin").read_bytes()
        comm_doc = json.loads((HERE / "records.json").read_text())
        check(blob == comm_blob, "recomputed placed.bin differs from committed placed.bin")
        check(doc == comm_doc, "recomputed records.json differs from committed records.json")
        s = doc["summary"]
        if args.self_test:
            c = run_controls(img, blob, doc)
            print(f"SELF-TEST PASS: {s['windows']} windows ({s['bytes']}/{s['bytes']} B raw-equal, {s['relocations']} relocations audited incl. {s['gottpoff_ie_le_relaxations']} TLS relaxations, {c['controls_rejected']}/8 controls rejected)")
        else:
            print(f"CHECK PASS: {s['windows']} windows ({s['bytes']}/{s['bytes']} B raw-equal, {s['relocations']} relocations audited)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
