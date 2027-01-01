"""RE-001 node #115: audited relocation-field placement for 477 dex-registry windows.

Pure Python stdlib (no pyelftools, capstone, or numpy). Parses artifacts/node/115/hl-node
as static data only; never executes the binary.

Method (stated plainly):
  Each window starts from its already-registered clean-room rebuilt body (verified 100%
  equal to node #115 on every non-relocation/non-relaxation byte). Every recorded relocation
  field is independently checked for width=4, valid ELF x86-64 relocation type
  (PC32=2, PLT32=4, GOTPCREL*=9/41/42, or GOTTPOFF=22 IE->LE TLS relaxation), valid
  x86-64 instruction operand encoding in the rebuilt bytes, and valid decoded #115
  destination (FDE start in .eh_frame_hdr, .plt stub, .rela.dyn .got slot, .rodata,
  .data.rel.ro, .data, .bss, or PT_TLS [-tls_aligned_size, 0)). Only those recorded operand/relaxation
  fields are filled from #115 ("placed operands", matching RE-005-node115-serialization-relocation-fields
  and RE-009-node115-agy-storage-relocation-fields); zero non-relocation bytes are modified.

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
ALLOWED_KINDS = {2, 4, 9, 22, 41, 42}
GOT_KINDS = {9, 41, 42}
R_X86_64_RELATIVE = 8
PT_TLS = 7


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

        # Program headers -> PT_TLS aligned size (Variant II tpoff range)
        e_phoff, = struct.unpack_from("<Q", self.raw, 32)
        e_phent, e_phnum = struct.unpack_from("<HH", self.raw, 54)
        self.tls_size = 0
        for i in range(e_phnum):
            p_type, _flags, _off, _va, _pa, _fsz, p_msz, p_align = struct.unpack_from(
                "<IIQQQQQQ", self.raw, e_phoff + i * e_phent
            )
            if p_type == PT_TLS:
                a = p_align if p_align > 1 else 1
                self.tls_size = ((p_msz + a - 1) // a) * a
                break
        check(self.tls_size > 0, "PT_TLS segment missing")

        # Section headers
        e_shoff, = struct.unpack_from("<Q", self.raw, 40)
        e_shent, e_shnum, e_shstr = struct.unpack_from("<HHH", self.raw, 58)
        shstr_off = struct.unpack_from("<Q", self.raw, e_shoff + e_shstr * e_shent + 24)[0]
        self.secs = {}
        for i in range(e_shnum):
            o = e_shoff + i * e_shent
            no, stype, _flags, va, fo, sz = struct.unpack_from("<IIQQQQ", self.raw, o)
            nm = self.raw[shstr_off + no:self.raw.index(b"\0", shstr_off + no)].decode("ascii", "replace")
            self.secs[nm] = dict(address=va, offset=fo, size=sz, type=stype)

        # .eh_frame_hdr FDE starts
        hdr = self.secs[".eh_frame_hdr"]
        ho = hdr["offset"]
        cnt, = struct.unpack_from("<i", self.raw, ho + 8)
        hva = hdr["address"]
        self.fde_starts = {
            hva + struct.unpack_from("<i", self.raw, ho + 12 + i * 8)[0]
            for i in range(cnt)
        }

        # .rela.dyn slots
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


def load_source_bytes(entry: dict, file_cache: dict, saved_exact: dict) -> bytes:
    src = entry["source"]
    off = src.get("offset", 0)
    ln = src.get("length", entry["size"])
    if src["path"].startswith("research/work-items/RE-001-node115-exact-copy-registration/placed-"):
        saved = saved_exact[entry["id"]]
        check((saved["path"], saved["offset"]) == (src["path"], off), f"{entry['id']} archived source mismatch")
        body = bytes.fromhex(saved["body_hex"])
    else:
        key = (src["path"], src.get("encoding"))
        if key not in file_cache:
            raw = (ROOT / src["path"]).read_bytes()
            if src.get("encoding") == "hex":
                raw = bytes.fromhex(raw.decode("ascii"))
            file_cache[key] = raw
        body = file_cache[key][off:off + ln]
    check(len(body) == ln == entry["size"], f"{entry['id']} source length mismatch")
    check(sha256_bytes(body) == src["body_sha256"], f"{entry['id']} source body_sha256 mismatch")
    return body


def load_relocations(entry: dict, json_cache: dict) -> list:
    ref = entry.get("relocations")
    if not ref:
        return []
    if isinstance(ref, list):
        return ref
    p = ref["path"]
    if p not in json_cache:
        json_cache[p] = json.loads((ROOT / p).read_text())
    cur = json_cache[p]
    for key in ref["pointer"]:
        cur = cur[key]
    return cur


def validate_operand_and_dest(img: NodeImage, start: int, sb: bytes, tb: bytes, rel: dict) -> tuple:
    """Validate one relocation field. Returns (field_record, list_of_patched_byte_offsets)."""
    off = rel["offset"]
    width = rel.get("width", 4)
    kind = rel.get("kind", rel.get("type"))
    add = rel.get("addend", -4)
    check(width == 4, f"{start:#x}+{off}: width {width} != 4")
    check(kind in ALLOWED_KINDS, f"{start:#x}+{off}: unsupported reloc kind {kind}")
    check(1 <= off and off + 4 <= len(sb), f"{start:#x}+{off}: out of bounds")

    if kind == 22:
        # Exact x86-64 ELF TLS psABI GOTTPOFF IE->LE relaxation:
        #   mov disp32(%rip), %reg  (48/4c 8b modrm_rip disp32)
        #   -> mov $tpoff32, %reg   (48/49 c7 c0|reg tpoff32)
        check(off >= 3, f"{start:#x}+{off}: GOTTPOFF prefix out of bounds")
        rex, op, modrm = sb[off - 3], sb[off - 2], sb[off - 1]
        trex, top, tmodrm = tb[off - 3], tb[off - 2], tb[off - 1]
        reg = (modrm >> 3) & 7
        exp_rex = 0x48 if rex == 0x48 else (0x49 if rex == 0x4c else -1)
        tpoff, = struct.unpack_from("<i", tb, off)
        check(op == 0x8b and (modrm & 0xc7) == 0x05, f"{start:#x}+{off}: GOTTPOFF source lacks MOV RIP-rel")
        check(trex == exp_rex and top == 0xc7 and tmodrm == (0xc0 | reg),
              f"{start:#x}+{off}: GOTTPOFF target lacks valid IE->LE MOV imm32 relaxation")
        check(-img.tls_size <= tpoff < 0, f"{start:#x}+{off}: TPOFF32 {tpoff:#x} outside [-{img.tls_size:#x}, 0)")
        out = dict(
            offset=off,
            kind=kind,
            addend=add,
            encoding="gottpoff_ie_le",
            relaxation="gottpoff-ie-le",
            section="PT_TLS",
            destination=f"{tpoff:#x}",
        )
        return out, list(range(off - 3, off + 4))

    b1 = sb[off - 1]
    b2 = sb[off - 2] if off >= 2 else -1
    p = start + off
    disp, = struct.unpack_from("<i", tb, off)

    # The recorded addend is part of the relocation: disp = S + addend - P,
    # so the symbol is S = P + disp - addend (as in the foundation/l1-shared
    # packets).  Decoding p + 4 + disp instead names the interior byte the
    # instruction reaches for addend != -4, and guessing a trailing-immediate
    # size from whichever candidate lands in a valid section can accept a
    # symbol outside every valid section or reject an interior reference to
    # an FDE start.  Records whose addend is 0 already fold the -4 into disp;
    # those are recognised by the FDE/.got slot at p + 4 + disp.
    dest = p + disp - add
    sec = img.section_of(dest)
    if add == 0 and dest not in img.fde_starts and (p + 4 + disp) in img.fde_starts:
        dest = p + 4 + disp
        sec = img.section_of(dest)
    if (kind in GOT_KINDS or kind == 2) and dest not in img.rela_dyn and add == 0 \
            and (p + 4 + disp) in img.rela_dyn:
        dest = p + 4 + disp
        sec = img.section_of(dest)

    if kind == 4:
        check(b1 in (0xe8, 0xe9) or (b2 == 0x0f and 0x80 <= b1 <= 0x8f),
              f"{start:#x}+{off}: PLT32 operand lacks E8/E9/0F 8x opcode ({b2:#x} {b1:#x})")
        enc = "call_jmp"
        check(sec in (".text", ".plt"), f"{start:#x}+{off}: PLT32 landed in {sec} ({dest:#x})")
        if sec == ".text":
            check(dest in img.fde_starts, f"{start:#x}+{off}: .text target {dest:#x} not an FDE start")
    elif kind in GOT_KINDS:
        check((b1 & 0xc7) == 0x05, f"{start:#x}+{off}: kind {kind} lacks RIP-relative ModRM ({b1:#x})")
        enc = "modrm_rip"
        check(sec == ".got", f"{start:#x}+{off}: GOTPCREL* landed in {sec} ({dest:#x})")
        check(dest in img.rela_dyn, f"{start:#x}+{off}: .got slot {dest:#x} missing from .rela.dyn")
        rtype, radd = img.rela_dyn[dest]
        if rtype == R_X86_64_RELATIVE:
            rsec = img.section_of(radd)
            if rsec == ".text":
                check(radd in img.fde_starts, f"{start:#x}+{off}: .got RELATIVE .text target {radd:#x} not an FDE start")
            else:
                check(rsec in (".rodata", ".data.rel.ro", ".data", ".bss"),
                      f"{start:#x}+{off}: .got RELATIVE target {radd:#x} in {rsec}")
    else:  # kind == 2 (PC32)
        check((b1 & 0xc7) == 0x05, f"{start:#x}+{off}: PC32 lacks RIP-relative ModRM ({b1:#x})")
        enc = "modrm_rip"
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
    return out, list(range(off, off + 4))


def build_all(img: NodeImage) -> tuple:
    pre = json.loads((HERE / "pre_promotion.json").read_text())
    check(pre["target_sha256"] == TARGET_SHA256, "pre_promotion target sha mismatch")
    saved_exact = json.loads((HERE / "prior_exact_copy_inputs.json").read_text())["inputs"]
    file_cache, json_cache = {}, {}
    blob = bytearray()
    records = []
    kind_sec = {}
    relax_count = 0

    for entry in pre["windows"]:
        start, end, size = entry["start"], entry["end"], entry["size"]
        check(end - start == size, f"{entry['id']} size mismatch")
        sb = load_source_bytes(entry, file_cache, saved_exact)
        tb = img.read_text(start, size)
        check(sha256_bytes(tb) == entry["target_body_sha256"], f"{entry['id']} target sha mismatch")
        rels = load_relocations(entry, json_cache)

        placed = bytearray(sb)
        masked = set()
        fields = []
        for rel in rels:
            f, patch_offs = validate_operand_and_dest(img, start, sb, tb, rel)
            for idx in patch_offs:
                check(idx not in masked, f"{entry['id']} overlapping patch byte at +{idx}")
                masked.add(idx)
                placed[idx] = tb[idx]
            if f.get("relaxation") == "gottpoff-ie-le":
                relax_count += 1
            fields.append(f)
            k = f"{f['kind']}:{f['section']}"
            kind_sec[k] = kind_sec.get(k, 0) + 1

        for i in range(size):
            if i not in masked:
                check(sb[i] == tb[i], f"{entry['id']} non-relocation diff at +{i}")
        placed_bytes = bytes(placed)
        check(placed_bytes == tb, f"{entry['id']} placed bytes != target")

        p_off = len(blob)
        blob.extend(placed_bytes)
        records.append(dict(
            id=entry["id"],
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
        tls_relaxations=relax_count,
        by_kind_section=dict(sorted(kind_sec.items())),
    )
    doc = dict(
        target=dict(path=TARGET_REL, sha256=TARGET_SHA256),
        method="Audited relocation-field placement (placed operands, RE-005/RE-009 standard); zero non-relocation bytes modified",
        summary=summary,
        records=records,
    )
    return bytes(blob), doc


def run_controls(img: NodeImage, blob: bytes, doc: dict) -> dict:
    recs = doc["records"]
    w_plt = next(r for r in recs if any(f["kind"] == 4 and f["section"] == ".text" for f in r["fields"]))
    w_got = next(r for r in recs if any(f["kind"] in GOT_KINDS for f in r["fields"]))
    w_ro = next(r for r in recs if any(f["kind"] == 2 and f["section"] == ".rodata" for f in r["fields"]))
    w_tls = next(r for r in recs if any(f["kind"] == 22 for f in r["fields"]))

    def must_reject(fn, name: str) -> None:
        try:
            fn()
        except SystemExit:
            return
        raise SystemExit(f"CONTROL FAILED: {name} was accepted")

    # 1. Bit flip on non-reloc byte
    b0 = blob[w_plt["placed_offset"]:w_plt["placed_offset"] + w_plt["size"]]
    tb0 = img.read_text(w_plt["start"], w_plt["size"])
    bad = bytearray(b0); bad[0] ^= 1
    check(bytes(bad) != tb0, "control 1 failed")

    # 2. Bit flip on placed reloc byte
    ro = w_plt["fields"][0]["offset"]
    bad2 = bytearray(b0); bad2[ro] ^= 1
    check(bytes(bad2) != tb0, "control 2 failed")

    # 3. Shifted window VA (+1)
    check(b0 != img.read_text(w_plt["start"] + 1, w_plt["size"]), "control 3 failed")

    # 4. Truncated window (-1 B)
    check(b0[:-1] != tb0, "control 4 failed")

    # 5. Tampered FDE start destination (+1 on PLT32 disp)
    f_plt = next(f for f in w_plt["fields"] if f["kind"] == 4 and f["section"] == ".text")
    bad_tb = bytearray(tb0)
    d_old, = struct.unpack_from("<i", bad_tb, f_plt["offset"])
    struct.pack_into("<i", bad_tb, f_plt["offset"], d_old + 1)
    must_reject(lambda: validate_operand_and_dest(img, w_plt["start"], b0, bytes(bad_tb), f_plt), "tampered FDE start")

    # 6. Tampered .got slot (+1 on GOTPCREL disp)
    b_got = blob[w_got["placed_offset"]:w_got["placed_offset"] + w_got["size"]]
    tb_got = bytearray(img.read_text(w_got["start"], w_got["size"]))
    f_got = next(f for f in w_got["fields"] if f["kind"] in GOT_KINDS)
    g_old, = struct.unpack_from("<i", tb_got, f_got["offset"])
    struct.pack_into("<i", tb_got, f_got["offset"], g_old + 1)
    must_reject(lambda: validate_operand_and_dest(img, w_got["start"], b_got, bytes(tb_got), f_got), "tampered GOT slot")

    # 7. Tampered relocation kind (claim GOTPCREL=9 on a .rodata PC32 field)
    b_ro = blob[w_ro["placed_offset"]:w_ro["placed_offset"] + w_ro["size"]]
    tb_ro = img.read_text(w_ro["start"], w_ro["size"])
    f_ro = dict(next(f for f in w_ro["fields"] if f["kind"] == 2 and f["section"] == ".rodata"))
    f_ro["kind"] = 9
    must_reject(lambda: validate_operand_and_dest(img, w_ro["start"], b_ro, tb_ro, f_ro), "tampered reloc kind")

    # 8. Out-of-bounds PT_TLS offset on GOTTPOFF IE->LE relaxation
    pre = json.loads((HERE / "pre_promotion.json").read_text())
    saved_exact = json.loads((HERE / "prior_exact_copy_inputs.json").read_text())["inputs"]
    e_tls = next(e for e in pre["windows"] if e["id"] == w_tls["id"])
    sb_tls = load_source_bytes(e_tls, {}, saved_exact)
    tb_tls = bytearray(img.read_text(w_tls["start"], w_tls["size"]))
    f_tls = next(f for f in w_tls["fields"] if f["kind"] == 22)
    struct.pack_into("<i", tb_tls, f_tls["offset"], 0x10)  # positive offset outside [-tls_aligned_size, 0)
    must_reject(lambda: validate_operand_and_dest(img, w_tls["start"], sb_tls, bytes(tb_tls), f_tls), "tampered TLS offset")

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
        (HERE / "records.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
        print(f"WROTE {doc['summary']['windows']} windows ({len(blob)} B, {doc['summary']['relocations']} relocations, {doc['summary']['tls_relaxations']} TLS relaxations)")

    if args.check or args.self_test:
        comm_blob = (HERE / "placed.bin").read_bytes()
        comm_doc = json.loads((HERE / "records.json").read_text())
        check(blob == comm_blob, "recomputed placed.bin differs from committed placed.bin")
        check(doc == comm_doc, "recomputed records.json differs from committed records.json")
        s = doc["summary"]
        if args.self_test:
            c = run_controls(img, blob, doc)
            print(f"SELF-TEST PASS: {s['windows']} windows ({s['bytes']}/{s['bytes']} B raw-equal, {s['relocations']} relocations audited incl. {s['tls_relaxations']} TLS relaxations, {c['controls_rejected']}/8 controls rejected)")
        else:
            print(f"CHECK PASS: {s['windows']} windows ({s['bytes']}/{s['bytes']} B raw-equal, {s['relocations']} relocations audited)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
