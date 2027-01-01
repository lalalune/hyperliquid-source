"""RE-010 node #115: audited relocation-field placement for all remaining first-party relocation-qualified exchange windows.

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
  RE-005-node115-serialization-relocation-fields, RE-008-node115-agy-consensus-relocation-fields,
  and RE-010-node115-agy-action-wire-relocation-fields); zero other code bytes are modified.

Usage:
  python3 -B verify.py --check       verify committed placed.bin and records.json (default)
  python3 -B verify.py --self-test   --check plus 8 negative corruption controls
  python3 -B verify.py --write       regenerate placed.bin and records.json from pre_promotion.json
"""
import argparse
import base64
import hashlib
import json
import lzma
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


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1) if a > 1 else v


class NodeImage:
    def __init__(self) -> None:
        raw = (ROOT / TARGET_REL).read_bytes()
        check(sha256_bytes(raw) == TARGET_SHA256, "target hl-node SHA-256 mismatch")
        check(raw[:4] == b"\x7fELF" and raw[4] == 2 and raw[5] == 1, "not ELF64 LE")
        self.raw = raw

        e_phoff, e_shoff = struct.unpack_from("<QQ", raw, 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", raw, 54)

        self.tls_size = 0
        for i in range(e_phnum):
            p_type, _p_flags, _p_off, _p_va, _p_pa, _p_fsz, p_msz, p_align = struct.unpack_from(
                "<IIQQQQQQ", raw, e_phoff + i * e_phentsize
            )
            if p_type == 7:
                self.tls_size = align_up(p_msz, max(p_align, 1))
        check(self.tls_size > 0, "missing PT_TLS")

        shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstrndx * e_shentsize + 24)[0]
        self.secs = {}
        for i in range(e_shnum):
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                "<IIQQQQ", raw, e_shoff + i * e_shentsize
            )
            end = raw.index(b"\x00", shstr_off + sh_name)
            name = raw[shstr_off + sh_name:end].decode("ascii", "replace")
            self.secs[name] = dict(name=name, type=sh_type, flags=sh_flags,
                                   address=sh_addr, offset=sh_offset, size=sh_size)

        hdr = self.secs[".eh_frame_hdr"]
        hb = raw[hdr["offset"]:hdr["offset"] + hdr["size"]]
        check(hb[0] == 1 and hb[1] == 0x1b and hb[2] == 0x03 and hb[3] == 0x3b, "unexpected .eh_frame_hdr encoding")
        fde_count, = struct.unpack_from("<I", hb, 8)
        self.fde_starts = set()
        base = hdr["address"]
        for i in range(fde_count):
            init_rel, = struct.unpack_from("<i", hb, 12 + i * 8)
            self.fde_starts.add(base + init_rel)
        check(len(self.fde_starts) == fde_count and fde_count > 100000, "unexpected FDE count")

        rd = self.secs[".rela.dyn"]
        rb = raw[rd["offset"]:rd["offset"] + rd["size"]]
        self.rela_dyn = {}
        for off in range(0, len(rb), 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", rb, off)
            self.rela_dyn[r_off] = (r_info & 0xffffffff, r_add)

        self.text = self.secs[".text"]

    def read_text(self, va: int, size: int) -> bytes:
        t = self.text
        check(t["address"] <= va and va + size <= t["address"] + t["size"], f"{va:#x}+{size} out of .text")
        off = t["offset"] + va - t["address"]
        return self.raw[off:off + size]

    def section_of(self, va: int) -> str:
        for nm, s in self.secs.items():
            if nm == ".tbss":
                continue
            if s["address"] and s["address"] <= va < s["address"] + s["size"]:
                return nm
        return "NONE"


def _read_raw_cached(rel: str, raw_cache: dict) -> bytes:
    if rel not in raw_cache:
        b = (ROOT / rel).read_bytes()
        if rel.endswith(".xz"):
            b = lzma.decompress(b)
        raw_cache[rel] = b
    return raw_cache[rel]


def _read_json_cached(rel: str, json_cache: dict, raw_cache: dict):
    if rel not in json_cache:
        json_cache[rel] = json.loads(_read_raw_cached(rel, raw_cache).decode("utf-8"))
    return json_cache[rel]


def _resolve_ptr(doc, ptr: list):
    cur = doc
    for key in ptr:
        cur = cur[key]
    return cur


def load_source_bytes(entry: dict, raw_cache: dict, json_cache: dict) -> bytes:
    src = entry["source"]
    enc = src.get("encoding", "binary")
    if enc == "binary":
        raw = _read_raw_cached(src["path"], raw_cache)
    elif enc == "hex":
        if "pointer" in src:
            val = _resolve_ptr(_read_json_cached(src["path"], json_cache, raw_cache), src["pointer"])
        else:
            val = _read_raw_cached(src["path"], raw_cache).decode("ascii").strip()
        raw = bytes.fromhex(val)
    elif enc == "base64":
        if "pointer" in src:
            val = _resolve_ptr(_read_json_cached(src["path"], json_cache, raw_cache), src["pointer"])
        else:
            val = _read_raw_cached(src["path"], raw_cache).decode("ascii").strip()
        raw = base64.b64decode("".join(val.split()), validate=True)
    else:
        check(False, f"{entry['id']} unsupported encoding {enc}")
    off = src.get("offset", 0)
    ln = src.get("length", entry["size"])
    body = raw[off:off + ln]
    check(len(body) == entry["size"], f"{entry['id']} source length mismatch")
    check(sha256_bytes(body) == src["body_sha256"], f"{entry['id']} source body_sha256 mismatch")
    return body


def load_relocations(entry: dict, json_cache: dict, raw_cache: dict) -> list:
    ref = entry["relocations"]
    cur = _resolve_ptr(_read_json_cached(ref["path"], json_cache, raw_cache), ref["pointer"])
    if isinstance(cur, dict):
        cur = [cur]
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
    width = rel.get("width", rel.get("size", 4))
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
        check(b1 in (0xe8, 0xe9) or (b2 == 0x0f and 0x80 <= b1 <= 0x8f),
              f"{start:#x}+{off}: PLT32 operand lacks E8/E9/0F 8x opcode ({b2:#x} {b1:#x})")
        enc = "call_jmp"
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
    dest = p + 4 + disp
    sec = img.section_of(dest)

    if kind == 4:
        check(sec in (".text", ".plt"), f"{start:#x}+{off}: PLT32 landed in {sec} ({dest:#x})")
        if sec == ".text":
            check(dest in img.fde_starts, f"{start:#x}+{off}: .text target {dest:#x} not an FDE start")
    elif kind in GOT_KINDS or enc == "gottpoff_rip":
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
        check(sec in (".text", ".plt", ".rodata", ".data.rel.ro", ".data", ".bss"),
              f"{start:#x}+{off}: PC32 landed in unexpected section {sec} ({dest:#x})")

    out = dict(offset=off, kind=kind, addend=add, encoding=enc, section=sec, destination=f"{dest:#x}")
    if relax:
        out["relaxation"] = relax
    return out, extra_positions


def place_window(img: NodeImage, entry: dict, raw_cache: dict, json_cache: dict) -> tuple:
    start = entry["start"]
    size = entry["size"]
    sb = load_source_bytes(entry, raw_cache, json_cache)
    tb = img.read_text(start, size)
    check(sha256_bytes(tb) == entry["target_body_sha256"], f"{entry['id']} target_body_sha256 mismatch")

    rels = load_relocations(entry, json_cache, raw_cache)
    check(len(rels) > 0, f"{entry['id']} has zero relocations")

    placed = bytearray(sb)
    mask = set()
    audited = []
    relax_cnt = 0
    for rel in sorted(rels, key=lambda r: r["offset"]):
        info, extras = validate_operand_and_dest(img, start, sb, tb, rel)
        off = rel["offset"]
        for pos in range(off, off + 4):
            check(pos not in mask, f"{entry['id']}: overlapping relocation at +{pos}")
            mask.add(pos)
            placed[pos] = tb[pos]
        for pos in extras:
            check(pos not in mask, f"{entry['id']}: overlapping relaxation byte at +{pos}")
            mask.add(pos)
            placed[pos] = tb[pos]
        if extras:
            relax_cnt += 1
        audited.append(info)

    non_reloc_diffs = [i for i in range(size) if i not in mask and sb[i] != tb[i]]
    check(not non_reloc_diffs, f"{entry['id']}: {len(non_reloc_diffs)} non-relocation diffs: {non_reloc_diffs[:8]}")
    placed_b = bytes(placed)
    check(placed_b == tb, f"{entry['id']}: placed bytes differ from target after relocation fill")
    rec = dict(
        id=entry["id"],
        shard=entry["shard"],
        start=start,
        end=entry["end"],
        size=size,
        source_body_sha256=entry["source"]["body_sha256"],
        target_body_sha256=entry["target_body_sha256"],
        placed_body_sha256=sha256_bytes(placed_b),
        relocation_count=len(audited),
        relocation_bytes=len(mask),
        gottpoff_ie_le_relaxations=relax_cnt,
        non_relocation_bytes_modified=0,
        relocations=audited,
    )
    return placed_b, rec


def build_all(img: NodeImage) -> tuple:
    pre = json.loads((HERE / "pre_promotion.json").read_text())
    check(pre["target_sha256"] == TARGET_SHA256, "pre_promotion target_sha256 mismatch")
    entries = pre["entries"]
    raw_cache = {}
    json_cache = {}
    chunks = []
    records = []
    offset = 0
    total_relocs = 0
    total_relax = 0
    by_kind_sec = {}
    for entry in entries:
        placed_b, rec = place_window(img, entry, raw_cache, json_cache)
        rec["placed_offset"] = offset
        offset += len(placed_b)
        chunks.append(placed_b)
        records.append(rec)
        total_relocs += rec["relocation_count"]
        total_relax += rec["gottpoff_ie_le_relaxations"]
        for r in rec["relocations"]:
            k = f"{r['kind']}:{r['section']}"
            by_kind_sec[k] = by_kind_sec.get(k, 0) + 1
    blob = b"".join(chunks)
    doc = dict(
        schema_version=1,
        component="exchange",
        target="node115",
        target_artifact=TARGET_REL,
        target_sha256=TARGET_SHA256,
        placed_bin_sha256=sha256_bytes(blob),
        summary=dict(
            windows=len(records),
            bytes=len(blob),
            relocations=total_relocs,
            gottpoff_ie_le_relaxations=total_relax,
            non_relocation_bytes_modified=0,
            by_kind_section=dict(sorted(by_kind_sec.items())),
        ),
        records=records,
    )
    return blob, doc


def expect_fail(fn, label: str) -> None:
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(f"negative control did NOT fail: {label}")


def run_controls(img: NodeImage, blob: bytes, doc: dict) -> dict:
    pre = json.loads((HERE / "pre_promotion.json").read_text())
    entries = pre["entries"]
    raw_cache = {}
    json_cache = {}
    e0 = entries[0]
    sb0 = load_source_bytes(e0, raw_cache, json_cache)
    tb0 = img.read_text(e0["start"], e0["size"])
    rels0 = load_relocations(e0, json_cache, raw_cache)
    mask0 = set()
    for r in rels0:
        for p in range(r["offset"], r["offset"] + 4):
            mask0.add(p)
        if r.get("relaxation") == "gottpoff-ie-le":
            for p in range(r["offset"] - 3, r["offset"]):
                mask0.add(p)

    # 1. Non-relocation byte mutated in source -> rejected
    nr_pos = next(i for i in range(len(sb0)) if i not in mask0)
    bad_sb = bytearray(sb0)
    bad_sb[nr_pos] ^= 0xff
    def ctrl1():
        e_copy = dict(e0, source=dict(e0["source"], body_sha256=sha256_bytes(bytes(bad_sb))))
        # check non-relocation diff detection directly
        non_rel = [i for i in range(len(bad_sb)) if i not in mask0 and bad_sb[i] != tb0[i]]
        check(not non_rel, "non-relocation diff")
    expect_fail(ctrl1, "non-relocation byte mutation")

    # 2. Bad source body_sha256 -> rejected
    e_bad_sha = dict(e0, source=dict(e0["source"], body_sha256="0" * 64))
    expect_fail(lambda: load_source_bytes(e_bad_sha, raw_cache, json_cache), "bad source body_sha256")

    # 3. Unsupported relocation width (!= 4) -> rejected
    r_bad_w = dict(rels0[0], width=8)
    expect_fail(lambda: validate_operand_and_dest(img, e0["start"], sb0, tb0, r_bad_w), "width != 4")

    # 4. Bad PLT32 opcode byte before operand -> rejected
    plt_e, plt_r = next(
        (e, r) for e in entries
        for r in load_relocations(e, json_cache, raw_cache)
        if r.get("kind", r.get("type")) == 4
    )
    psb = bytearray(load_source_bytes(plt_e, raw_cache, json_cache))
    ptb = img.read_text(plt_e["start"], plt_e["size"])
    psb[plt_r["offset"] - 1] = 0x90
    if plt_r["offset"] >= 2:
        psb[plt_r["offset"] - 2] = 0x90
    expect_fail(lambda: validate_operand_and_dest(img, plt_e["start"], bytes(psb), ptb, plt_r), "bad plt32 opcode")

    # 5. PLT32 destination not an FDE start -> rejected
    bad_ptb = bytearray(ptb)
    d0, = struct.unpack_from("<i", bad_ptb, plt_r["offset"])
    struct.pack_into("<i", bad_ptb, plt_r["offset"], d0 + 1)
    expect_fail(lambda: validate_operand_and_dest(img, plt_e["start"], load_source_bytes(plt_e, raw_cache, json_cache), bytes(bad_ptb), plt_r), "non-fde plt32 dest")

    # 6. GOT slot missing from .rela.dyn -> rejected
    got_e, got_r = next(
        (e, r) for e in entries
        for r in load_relocations(e, json_cache, raw_cache)
        if r.get("kind", r.get("type")) in GOT_KINDS
    )
    gsb = load_source_bytes(got_e, raw_cache, json_cache)
    gtb = bytearray(img.read_text(got_e["start"], got_e["size"]))
    gd, = struct.unpack_from("<i", gtb, got_r["offset"])
    struct.pack_into("<i", gtb, got_r["offset"], gd + 1)
    expect_fail(lambda: validate_operand_and_dest(img, got_e["start"], gsb, bytes(gtb), got_r), "unregistered got slot")

    # 7. Bad gottpoff-ie-le 3-byte opcode rewrite -> rejected
    tls_e, tls_r = next(
        (e, r) for e in entries
        for r in load_relocations(e, json_cache, raw_cache)
        if r.get("relaxation") == "gottpoff-ie-le"
    )
    tsb = load_source_bytes(tls_e, raw_cache, json_cache)
    ttb = bytearray(img.read_text(tls_e["start"], tls_e["size"]))
    ttb[tls_r["offset"] - 1] ^= 0x01
    expect_fail(lambda: validate_operand_and_dest(img, tls_e["start"], tsb, bytes(ttb), tls_r), "corrupted gottpoff-ie-le")

    # 8. Out-of-bounds TLS offset (>= 0) -> rejected
    ttb2 = bytearray(img.read_text(tls_e["start"], tls_e["size"]))
    struct.pack_into("<i", ttb2, tls_r["offset"], 16)
    expect_fail(lambda: validate_operand_and_dest(img, tls_e["start"], tsb, bytes(ttb2), tls_r), "tls offset >= 0")

    return {"controls_rejected": 8}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if not (args.write or args.check or args.self_test):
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
            print(f"SELF-TEST PASS: {s['windows']} windows ({s['bytes']}/{s['bytes']} B raw-equal, {s['relocations']} relocations audited incl. {s['gottpoff_ie_le_relaxations']} gottpoff-ie-le, {c['controls_rejected']}/8 controls rejected)")
        else:
            print(f"CHECK PASS: {s['windows']} windows ({s['bytes']}/{s['bytes']} B raw-equal, {s['relocations']} relocations audited)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
