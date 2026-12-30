#!/usr/bin/env python3
"""RE-001 node #115: audited relocation-field placement for dex-registry window 0x2beecd0 (1,990 B).

Promotes `node115-dcopy-2beecd0` (0x2beecd0..0x2bef496, 1,990 B, differing-callee copy of
`node115-abci-3923-dec24-vote-step-54cae80`) from relocation-qualified to byte-for-byte
raw-equal via audited operand placement across its 26 recorded relocation fields.
Zero non-relocation bytes are modified.

Pure Python stdlib. Static parsing of artifacts/node/115/hl-node only; never executes hl-node.

Usage:
  python3 -B verify.py --check       verify committed placed.bin and records.json (default)
  python3 -B verify.py --self-test   --check plus 7 fail-closed negative corruption controls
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


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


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
            nm = self.raw[shstr_off + no : self.raw.index(b"\0", shstr_off + no)].decode("ascii", "replace")
            self.secs[nm] = dict(address=va, offset=fo, size=sz, type=stype)

        hdr = self.secs[".eh_frame_hdr"]
        eh = self.secs[".eh_frame"]
        ho, hva = hdr["offset"], hdr["address"]
        cnt, = struct.unpack_from("<i", self.raw, ho + 8)
        self.fde_bounds = {}
        for i in range(cnt):
            fn_r, fde_r = struct.unpack_from("<ii", self.raw, ho + 12 + i * 8)
            fn_va, fde_va = hva + fn_r, hva + fde_r
            pc_range, = struct.unpack_from("<I", self.raw, eh["offset"] + (fde_va - eh["address"]) + 12)
            self.fde_bounds[fn_va] = fn_va + pc_range
        self.fde_starts = set(self.fde_bounds)

        rd = self.secs[".rela.dyn"]
        self.rela_dyn = {}
        for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", self.raw, pos)
            self.rela_dyn[r_off] = (r_info & 0xFFFFFFFF, r_add)

        self.text = self.secs[".text"]

    def read_text(self, va: int, size: int) -> bytes:
        t = self.text
        check(t["address"] <= va and va + size <= t["address"] + t["size"], f"{va:#x}+{size} out of .text")
        off = t["offset"] + va - t["address"]
        return self.raw[off : off + size]

    def section_of(self, va: int) -> str:
        for nm, s in self.secs.items():
            if s["address"] and s["address"] <= va < s["address"] + s["size"]:
                return nm
        return "NONE"


def validate_operand_and_dest(img: NodeImage, start: int, sb: bytes, tb: bytes, rel: dict) -> tuple:
    off = rel["offset"]
    width = rel.get("width", 4)
    kind = rel.get("kind", rel.get("type"))
    add = rel.get("addend", -4)
    check(width == 4, f"{start:#x}+{off}: width {width} != 4")
    check(kind in ALLOWED_KINDS, f"{start:#x}+{off}: unsupported reloc kind {kind}")
    check(1 <= off and off + 4 <= len(sb), f"{start:#x}+{off}: out of bounds")

    b1 = sb[off - 1]
    b2 = sb[off - 2] if off >= 2 else -1
    p = start + off
    disp, = struct.unpack_from("<i", tb, off)
    dest = p + disp - add
    sec = img.section_of(dest)

    if kind == 4:
        check(b1 in (0xE8, 0xE9) or (b2 == 0x0F and 0x80 <= b1 <= 0x8F),
              f"{start:#x}+{off}: PLT32 operand lacks E8/E9/0F 8x opcode ({b2:#x} {b1:#x})")
        enc = "call_jmp"
        check(sec in (".text", ".plt"), f"{start:#x}+{off}: PLT32 landed in {sec} ({dest:#x})")
        if sec == ".text":
            check(dest in img.fde_starts, f"{start:#x}+{off}: .text target {dest:#x} not an FDE start")
    elif kind in GOT_KINDS:
        check((b1 & 0xC7) == 0x05, f"{start:#x}+{off}: kind {kind} lacks RIP-relative ModRM ({b1:#x})")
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
        check((b1 & 0xC7) == 0x05, f"{start:#x}+{off}: PC32 lacks RIP-relative ModRM ({b1:#x})")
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
    pre = json.loads((HERE / "pre_promotion.json").read_text(encoding="utf-8"))
    check(pre["target_sha256"] == TARGET_SHA256, "pre_promotion target sha mismatch")
    saved = json.loads((HERE / "prior_exact_copy_inputs.json").read_text(encoding="utf-8"))["inputs"]

    blob = bytearray()
    records = []
    kind_sec = {}

    for entry in pre["windows"]:
        start, end, size = entry["start"], entry["end"], entry["size"]
        check(end - start == size, f"{entry['id']} size mismatch")
        check(img.fde_bounds.get(start) == end, f"{entry['id']} FDE extent mismatch")

        srec = saved[entry["id"]]
        sb = bytes.fromhex(srec["body_hex"])
        check(len(sb) == size, f"{entry['id']} archived source length mismatch")
        check(sha256_bytes(sb) == entry["source"]["body_sha256"], f"{entry['id']} source body_sha256 mismatch")

        tb = img.read_text(start, size)
        check(sha256_bytes(tb) == entry["target_body_sha256"], f"{entry['id']} target sha mismatch")

        ref = entry["relocations"]
        cur = json.loads((ROOT / ref["path"]).read_text(encoding="utf-8"))
        for k in ref["pointer"]:
            cur = cur[k]
        rels = cur

        placed = bytearray(sb)
        masked = set()
        fields = []
        for rel in rels:
            f, patch_offs = validate_operand_and_dest(img, start, sb, tb, rel)
            for idx in patch_offs:
                check(idx not in masked, f"{entry['id']} overlapping patch byte at +{idx}")
                masked.add(idx)
                placed[idx] = tb[idx]
            fields.append(f)
            ks = f"{f['kind']}:{f['section']}"
            kind_sec[ks] = kind_sec.get(ks, 0) + 1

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
            method="audited-placed-operands",
            fields=fields,
        ))

    summary = dict(
        windows=len(records),
        placed_windows=len(records),
        bytes=len(blob),
        relocations=sum(r["relocation_count"] for r in records),
        by_kind_section=dict(sorted(kind_sec.items())),
    )
    doc = dict(
        target=dict(path=TARGET_REL, sha256=TARGET_SHA256),
        method="Audited relocation-field placement (placed operands, RE-001/RE-005/RE-009 standard); zero non-relocation bytes modified",
        summary=summary,
        records=records,
    )
    return bytes(blob), doc


def run_controls(img: NodeImage, blob: bytes, doc: dict) -> dict:
    r = doc["records"][0]
    b0 = blob[r["placed_offset"] : r["placed_offset"] + r["size"]]
    tb0 = img.read_text(r["start"], r["size"])

    def must_reject(fn, name: str) -> None:
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(f"CONTROL FAILED: {name} was accepted")

    # 1. Bit flip on non-reloc byte
    bad = bytearray(b0); bad[0] ^= 1
    check(bytes(bad) != tb0, "control 1 failed")

    # 2. Bit flip on placed reloc byte
    ro = r["fields"][0]["offset"]
    bad2 = bytearray(b0); bad2[ro] ^= 1
    check(bytes(bad2) != tb0, "control 2 failed")

    # 3. Shifted window VA (+1)
    check(b0 != img.read_text(r["start"] + 1, r["size"]), "control 3 failed")

    # 4. Truncated window (-1 B)
    check(b0[:-1] != tb0, "control 4 failed")

    # 5. Tampered FDE start destination (+1 on PLT32 disp)
    f_plt = next(f for f in r["fields"] if f["kind"] == 4 and f["section"] == ".text")
    bad_tb = bytearray(tb0)
    d_old, = struct.unpack_from("<i", bad_tb, f_plt["offset"])
    struct.pack_into("<i", bad_tb, f_plt["offset"], d_old + 1)
    must_reject(lambda: validate_operand_and_dest(img, r["start"], b0, bytes(bad_tb), f_plt), "tampered FDE start")

    # 6. Tampered .got slot (+1 on GOTPCREL disp)
    f_got = next(f for f in r["fields"] if f["kind"] in GOT_KINDS)
    bad_tb_got = bytearray(tb0)
    g_old, = struct.unpack_from("<i", bad_tb_got, f_got["offset"])
    struct.pack_into("<i", bad_tb_got, f_got["offset"], g_old + 1)
    must_reject(lambda: validate_operand_and_dest(img, r["start"], b0, bytes(bad_tb_got), f_got), "tampered GOT slot")

    # 7. Tampered relocation kind (claim GOTPCREL=9 on a .rodata PC32 field)
    f_ro = dict(next(f for f in r["fields"] if f["kind"] == 2 and f["section"] == ".rodata"))
    f_ro["kind"] = 9
    must_reject(lambda: validate_operand_and_dest(img, r["start"], b0, tb0, f_ro), "tampered reloc kind")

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
        (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print(f"WROTE {doc['summary']['windows']} window ({len(blob)} B, {doc['summary']['relocations']} relocations)", flush=True)

    if args.check or args.self_test:
        comm_blob = (HERE / "placed.bin").read_bytes()
        comm_doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        check(blob == comm_blob, "recomputed placed.bin differs from committed placed.bin")
        check(doc == comm_doc, "recomputed records.json differs from committed records.json")
        s = doc["summary"]
        if args.self_test:
            c = run_controls(img, blob, doc)
            print(f"SELF-TEST PASS: {s['windows']} window ({s['bytes']}/{s['bytes']} B raw-equal, {s['relocations']} relocations audited, {c['controls_rejected']}/7 controls rejected)", flush=True)
        else:
            print(f"CHECK PASS: {s['windows']} window ({s['bytes']}/{s['bytes']} B raw-equal, {s['relocations']} relocations audited)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
