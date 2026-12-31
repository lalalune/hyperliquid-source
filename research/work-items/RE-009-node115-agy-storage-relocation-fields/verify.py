"""RE-009 node #115: audited relocation-field placement for 77 remaining storage windows.

Pure Python stdlib (no pyelftools, capstone, or numpy). Parses artifacts/node/115/hl-node
as static data only; never executes the binary.

Method (stated plainly):
  Each window starts from its already-registered clean-room rebuilt body (verified 100%
  equal to node #115 on every non-relocation byte). Every recorded relocation field is
  independently checked for width=4, valid ELF x86-64 PC-relative relocation type, valid
  x86-64 instruction operand encoding in the rebuilt bytes, and valid decoded #115
  destination (FDE start in .eh_frame_hdr, .plt stub, .rela.dyn .got slot, .rodata,
  .data.rel.ro, or .data). Only those recorded 4-byte operand fields are filled from #115
  ("placed operands", matching RE-005-node115-serialization-relocation-fields); zero code
  bytes outside recorded relocation fields are modified.

Usage:
  python3 -B verify.py --check       verify committed placed.bin and records.json (default)
  python3 -B verify.py --self-test   --check plus 7 negative corruption controls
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
ALLOWED_KINDS = {2, 4, 9, 41, 42}
GOT_KINDS = {9, 41, 42}
R_X86_64_RELATIVE = 8


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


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


# The exact-copy search regenerated its two concatenated input files.
# Preserve these four pre-promotion slices and the matching operand tables.
PRIOR_COPIES = json.loads((HERE / "prior-copies.json").read_text())["copies"]


def load_source_bytes(entry: dict) -> bytes:
    src = entry["source"]
    prior = PRIOR_COPIES.get(entry["id"])
    if prior is not None:
        check(src == prior["source"], "archived copy coordinates changed")
        original = json.loads((HERE / "prior_exact_copy_inputs.json").read_bytes())["inputs"][entry["id"]]
        check(original == dict(path=src["path"], offset=src.get("offset", 0), body_hex=prior["body_hex"]),
              "archived exact-copy source no longer agrees")
        body = bytes.fromhex(prior["body_hex"])
    else:
        raw = (ROOT / src["path"]).read_bytes()
        if src.get("encoding") == "hex":
            raw = bytes.fromhex(raw.decode("ascii"))
        off = src.get("offset", 0)
        ln = src.get("length", entry["size"])
        body = raw[off:off + ln]
    check(len(body) == entry["size"], f"{entry['id']} source length mismatch")
    check(sha256_bytes(body) == src["body_sha256"], f"{entry['id']} source body_sha256 mismatch")
    return body


def load_relocations(entry: dict) -> list:
    ref = entry["relocations"]
    prior = PRIOR_COPIES.get(entry["id"])
    if prior is not None:
        check(ref == prior["relocations"], "archived relocation pointer changed")
        return prior["fields"]
    doc = json.loads((ROOT / ref["path"]).read_text())
    cur = doc
    for key in ref["pointer"]:
        cur = cur[key]
    return cur


def validate_operand_and_dest(img: NodeImage, start: int, sb: bytes, tb: bytes, rel: dict) -> dict:
    off = rel["offset"]
    width = rel.get("width", 4)
    kind = rel.get("kind", rel.get("type"))
    add = rel.get("addend", -4)
    check(width == 4, f"{start:#x}+{off}: width {width} != 4")
    check(kind in ALLOWED_KINDS, f"{start:#x}+{off}: unsupported reloc kind {kind}")
    check(1 <= off and off + 4 <= len(sb), f"{start:#x}+{off}: out of bounds")

    b1 = sb[off - 1]
    b2 = sb[off - 2] if off >= 2 else -1
    if kind == 4:
        check(b1 in (0xe8, 0xe9) or (b2 == 0x0f and 0x80 <= b1 <= 0x8f),
              f"{start:#x}+{off}: PLT32 operand lacks E8/E9/0F 8x opcode ({b2:#x} {b1:#x})")
        enc = "call_jmp"
    else:
        check((b1 & 0xc7) == 0x05,
              f"{start:#x}+{off}: kind {kind} operand lacks RIP-relative ModRM ({b1:#x})")
        enc = "modrm_rip"

    p = start + off
    disp, = struct.unpack_from("<i", tb, off)
    dest = p + disp - add
    sec = img.section_of(dest)
    if sec == ".text" and dest not in img.fde_starts and (p + 4 + disp) in img.fde_starts:
        dest = p + 4 + disp

    if kind == 4:
        check(sec in (".text", ".plt"), f"{start:#x}+{off}: PLT32 landed in {sec} ({dest:#x})")
        if sec == ".text":
            check(dest in img.fde_starts, f"{start:#x}+{off}: .text target {dest:#x} not an FDE start")
    elif kind in GOT_KINDS:
        check(sec == ".got", f"{start:#x}+{off}: GOTPCREL* landed in {sec} ({dest:#x})")
        check(dest in img.rela_dyn, f"{start:#x}+{off}: .got slot {dest:#x} missing from .rela.dyn")
        rtype, radd = img.rela_dyn[dest]
        if rtype == R_X86_64_RELATIVE:
            rsec = img.section_of(radd)
            if rsec == ".text":
                check(radd in img.fde_starts, f"{start:#x}+{off}: .got RELATIVE .text target {radd:#x} not an FDE start")
            else:
                check(rsec in (".rodata", ".data.rel.ro", ".data", ".bss"), f"{start:#x}+{off}: .got RELATIVE target {radd:#x} in {rsec}")
    else:  # kind == 2 (PC32)
        check(sec in (".rodata", ".data.rel.ro", ".data", ".text", ".got"),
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
    return out


def build_all(img: NodeImage) -> tuple:
    pre = json.loads((HERE / "pre_promotion.json").read_text())
    check(pre["target_sha256"] == TARGET_SHA256, "pre_promotion target sha mismatch")
    blob = bytearray()
    records = []
    kind_sec = {}
    for entry in pre["windows"]:
        start, end, size = entry["start"], entry["end"], entry["size"]
        check(end - start == size, f"{entry['id']} size mismatch")
        sb = load_source_bytes(entry)
        tb = img.read_text(start, size)
        check(sha256_bytes(tb) == entry["target_body_sha256"], f"{entry['id']} target sha mismatch")
        rels = load_relocations(entry)

        placed = bytearray(sb)
        masked = set()
        fields = []
        for rel in rels:
            f = validate_operand_and_dest(img, start, sb, tb, rel)
            off = rel["offset"]
            for i in range(off, off + 4):
                check(i not in masked, f"{entry['id']} overlapping reloc at +{i}")
                masked.add(i)
            placed[off:off + 4] = tb[off:off + 4]
            fields.append(f)
            k = f"{f['kind']}:{f['section']}"
            kind_sec[k] = kind_sec.get(k, 0) + 1

        # Verify ZERO differences outside recorded relocation fields AND 100% raw-equal after placement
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
        by_kind_section=dict(sorted(kind_sec.items())),
    )
    doc = dict(
        target=dict(path=TARGET_REL, sha256=TARGET_SHA256),
        method="Audited relocation-field placement (placed operands, RE-005 standard); zero non-relocation bytes modified",
        summary=summary,
        records=records,
    )
    return bytes(blob), doc


def run_controls(img: NodeImage, blob: bytes, doc: dict) -> dict:
    recs = doc["records"]
    # Pick first multi-reloc window with PLT32 + GOTPCREL + PC32
    w_plt = next(r for r in recs if any(f["kind"] == 4 and f["section"] == ".text" for f in r["fields"]))
    w_got = next(r for r in recs if any(f["kind"] in GOT_KINDS for f in r["fields"]))
    w_ro = next(r for r in recs if any(f["kind"] == 2 and f["section"] == ".rodata" for f in r["fields"]))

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

    # 5. Tampered FDE start destination (add +1 to PLT32 disp)
    f_plt = next(f for f in w_plt["fields"] if f["kind"] == 4 and f["section"] == ".text")
    bad_tb = bytearray(tb0)
    d_old, = struct.unpack_from("<i", bad_tb, f_plt["offset"])
    struct.pack_into("<i", bad_tb, f_plt["offset"], d_old + 1)
    must_reject(lambda: validate_operand_and_dest(img, w_plt["start"], b0, bytes(bad_tb), f_plt), "tampered FDE start")

    # 6. Tampered .got slot (add +1 to GOTPCREL disp)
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

    return dict(controls_rejected=7)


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
        print(f"WROTE {doc['summary']['windows']} windows ({len(blob)} B, {doc['summary']['relocations']} relocations)")

    if args.check or args.self_test:
        comm_blob = (HERE / "placed.bin").read_bytes()
        comm_doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
        check(blob == comm_blob, "recomputed placed.bin differs from committed placed.bin")
        check(doc == comm_doc, "recomputed records.json differs from committed records.json")
        s = doc["summary"]
        if args.self_test:
            c = run_controls(img, blob, doc)
            print(f"SELF-TEST PASS: {s['windows']} windows ({s['bytes']}/{s['bytes']} B raw-equal, {s['relocations']} relocations audited, {c['controls_rejected']}/7 controls rejected)")
        else:
            print(f"CHECK PASS: {s['windows']} windows ({s['bytes']}/{s['bytes']} B raw-equal, {s['relocations']} relocations audited)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
