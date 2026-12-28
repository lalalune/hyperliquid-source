"""RE-001 #3929, #115 User-keyed nested L1Map MessagePack readers."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
PACKETS = Path("research/work-items")
sys.path[:0] = [str(PACKETS / "RE-001-node115-genesis-account-cleanup"),
                str(PACKETS / "RE-001-node115-runtime-config-rmp")]
from replay import frames, check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
# Caller site, inner stride, any_inner, grow slot, constructor, normal drop, unwind row and Vec.
CASES = {
    0x596b740: (0x4a103f5, 112, 0x48a9930, 0x64e6658, 0x4db27b0, 0x5b4b5d0, 0x594f8b0, 0x59507e0),
    0x5972950: (0x4b96385, 96, 0x4b5f410, 0x64e6840, 0x4db45f0, 0x5b507f0, 0x594ed40, 0x594ff40),
    0x5974670: (0x4ae1255, 16, 0x4ab2710, 0x64e65d8, 0x4db9750, 0x5b4efb0, 0x5948320, 0x594b680),
    0x5976790: (0x4c0ad05, 96, 0x49d1830, 0x64e68c8, 0x4db1680, 0x5b4e320, 0x594fa50, 0x5950a10),
    0x5986210: (0x4a550c5, 112, 0x48e8e20, 0x64e6798, 0x4db6ca0, 0x5b4fdb0, 0x594ec90, 0x594fd50),
}
ROLES = ["_rjem_malloc", "User", "deserialize_newtype_struct", "any_inner", "grow_one",
         "from_unique_rows", "4drop", "_rjem_sdallocx", "duplicate key", "6custom",
         "handle_error", "_rjem_sdallocx", "_Unwind_Resume", "drop_in_place", "panic_in_cleanup",
         "drop_in_place", "_Unwind_Resume", "panic_in_cleanup"]
SLOTS = {"_rjem_malloc": 0x6355830, "grow_one": 0x43bbe90, "handle_error": 0x141e264,
         "_rjem_sdallocx": 0x635de30, "panic_in_cleanup": 0x1680cab}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Five nested User map readers in the second decoder copy', '', 'Foundation, Linux x86-64 hl-node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference 0c49ae0447. ELF VAs, ends exclusive. All five entries have blank', 'attribution in RE-001-node115-fde-residual-ledger-s3. Static comparison only.', '', '## Evidence and placement', '', '| Complete .text FDE | Caller and call | Value reader | Constructor | Vec drop | Inner stride |', '| --- | --- | --- | --- | --- | ---: |', '| 0x596b740..0x596bb10 | 0x4a102c0 +0x135 | 0x48a9930 | 0x4db27b0 | 0x5b4b5d0 | 112 |', '| 0x5972950..0x5972d20 | 0x4b96250 +0x135 | 0x4b5f410 | 0x4db45f0 | 0x5b507f0 | 96 |', '| 0x5974670..0x5974a40 | 0x4ae1120 +0x135 | 0x4ab2710 | 0x4db9750 | 0x5b4efb0 | 16 |', '| 0x5976790..0x5976b60 | 0x4c0abd0 +0x135 | 0x49d1830 | 0x4db1680 | 0x5b4e320 | 96 |', '| 0x5986210..0x59865e0 | 0x4a54f90 +0x135 | 0x48e8e20 | 0x4db6ca0 | 0x5b4fdb0 | 112 |', '', 'Each writer of the row vector caps the length hint at 0x4924 (1 MiB', 'divided by 56, rounded down). Zero bypasses allocation and the empty path', 'stores the capacity register at +0x218. The key call at +0xcf passes User', 'from 0x45a0ec to 0x479cce0. The value call is at +0x11e. Five different', 'growth slots resolve to 0x43bbe90, which sets r9d to 56. Failed construction', 'takes the duplicate key path through 0x9385ec and 0x4891b10. The normal', 'vector drop distinguishes the inner strides by multiplication by 112,', 'a five-bit shift followed by multiplication by three, or a four-bit shift.', 'The [earlier drop packet](../RE-001-node115-nested-row-vec-drop/) independently', 'identified the two 96-byte cases. Each reader has its own unwind row and', 'vector drops. [records.json](records.json) gives all 90 code operands,', 'call sites, .eh_frame offsets, normalized CFI rows, LSDA bytes, comparison', 'metrics, helper sizes, digests and raw difference offsets.', '', '## Reconstruction and controls', '', 'The evidence supports the foundation L1Map visit_map implementation over', 'User and nested maps. The 20-byte User, 32-byte map and padding occupy', '56 bytes. The inner keys and values in [module.rs](module.rs) are layout', 'stand-ins. The three specializations produce the same 976 unlinked bytes,', 'so the code section alone cannot identify the inner types. Their cleanup', 'symbols and target strides govern selection. Each target counts once.', '', '[build.sh](build.sh) uses the repository MIT second-copy L1Map and User', 'definitions from [the visitor packet](../RE-001-node115-foundation-l1-map-serde-visitors/).', "Separating the allocation module resolves the previous 980-byte probe's", 'constant zero. Instantiating append in the keys crate yields the indirect', 'growth call. [custom.rs](custom.rs) retains the iterator, cleanup and shared', 'error functions. Without retaining Error::custom the exploratory probe', 'inlined duplicate key handling (1,038 bytes with inline threshold 225).', 'These are probe choices. Original module boundaries and compiler flags', 'remain unknown.', '', 'Two builds agree on [objects.bin](objects.bin) and all five records.', "The symbol labels omit LLVM's .llvm. suffix for internal symbol uniqueness.", 'Only 18 four-byte compiler PC32, PLT32 and GOTPCREL fields per body, all', 'addend -4, are excluded from the aligned comparison. Each target has', '914/976 raw and 904/904 fixed bytes equal. Total 4,570/4,880 raw, 4,520/4,520', 'fixed. Zero raw-equal bodies. Each decoded field must reach its listed', 'destination, including the two literals, RELATIVE slots and the', '_Unwind_Resume PLT entry. Each 60-byte exception table matches directly.', 'Sixteen interpreted CFI rows per body agree after making PCs relative and', 'normalizing whitespace. The checker rejects flipping one bit in each code', 'or LSDA byte and truncating each function (5,185 controls).', '', 'The key decoder, custom error and three drop helpers per case agree outside', 'their own compiler fields. No helper credit. Local value dispatch is 2,072', 'versus 2,073 bytes, constructor 475 versus 469, growth 88 versus 100.', 'Transitive calls, concrete inner types, final linking, CIE/personality', 'encoding and full identity remain open. No gate change. Next compare the', 'inner dispatchers and the row readers they select.', '', '## Reproduce', '', 'From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),', 'Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and GNU readelf 2.42.', 'The existing RE-006 TWAP harness supplies locked offline dependencies.', 'Opt-level 3, checked overflow, 16 codegen units, ThinLTO import limit 65.', 'Only saved object sections are inspected. No target or probe execution.', 'Initial capture used --record followed by --register and make catalogue.', '', '```sh', 'set -e', 'p=research/work-items/RE-001-node115-nested-user-map-readers', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for d in work/user-maps-a work/user-maps-b; do', '    python3 -B "$p/check.py" --check "$d" >"$d.log"', '    diff -u "$p/offline.log" "$d.log"', 'done', 'python3 tools/byte_window_overlaps.py', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['5e7d9de62ba6c523a570ac08ca141ecbafacdeeccfd9eecb8d105173440ce3ab  README.md', '010f5b83bfd59967270576c2cb983b493ea4c496a03e77abc097e06710703734  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'eb6e039c005c5f2c00bc9e5516e99bac818011fcc93ad19c8cd8cbaa7f51c73f  custom.rs', '9cca504eaabbcbd4ca036bd9e8bc12b77c24699b0a924a9202df24eb9a938a62  module.rs', 'b3b3767909084b2d2129fec7bdb45769a5e21f689784454c9b62ef63642c6b1e  objects.bin', 'ec48d9332a18496b7b40de2dd8adfd6cd67c851a21d1d4f19b5f5aba326cb695  offline.log', '6821316f534e6d2f66db8e997aab7a0487251054bcfc4a7f6988395c4da5297f  records.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def objects(out):
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    defs = {}
    for path in sorted((out / "custom65").glob("custom.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym.name and sym["st_size"]:
                defs[sym.name] = (path, obj, sym)
    readers = {}
    for name, (path, obj, sym) in defs.items():
        if "state_map_b..read" not in name or "9visit_map" not in name or sym["st_size"] != 976:
            continue
        sec = obj.get_section(sym["st_shndx"])
        assert sym["st_value"] == 0 and len(sec.data()) == 976
        table = obj.get_section_by_name(".gcc_except_table."+name).data()
        assert len(table) == 60 and not obj.get_section_by_name(".rela.gcc_except_table."+name)
        rel = obj.get_section_by_name(".rela"+sec.name)
        fields = []
        for q, role in zip(rel.iter_relocations(), ROLES, strict=True):
            k, off = q["r_info_type"], q["r_offset"]
            assert q["r_addend"] == -4 and sec.data()[off:off+4] == bytes(4)
            ref = obj.get_section(rel["sh_link"]).get_symbol(q["r_info_sym"])
            label = ref.name or obj.get_section(ref["st_shndx"]).name
            if k == 2:
                assert role in ("User", "duplicate key")
                owner = obj
                if ref["st_shndx"] == "SHN_UNDEF":
                    _, owner, ref = defs[ref.name]
                pos = ref["st_value"]
                assert owner.get_section(ref["st_shndx"]).data()[pos:pos+len(role)] == role.encode()
            else:
                assert role in label and k == (9 if role in SLOTS else 4)
            fields.append(dict(kind=k, width=4, offset=off, symbol=label.partition(".llvm.")[0], role=role, addend=-4))
        row = fields[13]["symbol"]
        assert "keys..User" in row and "state_map_b..map..L1Map" in row
        stride, = [n for n, token in [(16, "u64$C$u64$GT$"), (96, "$u20$11$u5d$"), (112, "$u20$13$u5d$")]
                   if token in row and token in fields[15]["symbol"]]
        assert stride not in readers
        readers[stride] = (path, name, sec.data(), fields, table)
    assert sorted(readers) == [16, 96, 112]
    return readers, defs


def run(out):
    image = prior.NODE.read_bytes()
    assert sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("Linux AMD64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    links = {a: d for a, k, d in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    def body(a):
        return read(a, fdes[a]["end"] - a)

    plt = elf.get_section_by_name(".rela.plt")
    names = elf.get_section(plt["sh_link"])
    slot = prior.target(prior.insns(read(0x63f0a50, 6), 0x63f0a50)[0])
    assert [names.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
            if r["r_offset"] == slot] == ["_Unwind_Resume"]
    with (PACKETS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    readers, defs = objects(out)
    target_frames = dict(frames(prior.NODE, {(a, a+976) for a in CASES}))
    rows, rejected, blob = [], 0, b""
    for a, (site, stride, inner, grow, ctor, drop, row, vec) in CASES.items():
        fde = fdes[a]
        assert fde["section"] == ".text" and fde["end"] == a+976 == int(ledger[a]["end_va"], 16)
        assert fde["lsda"] == int(ledger[a]["lsda_va"], 16)
        parent, = [p for p, f in fdes.items() if p <= site < f["end"]]
        ins, = [i for i in prior.insns(body(parent), parent) if i.address == site]
        assert ins.mnemonic == "call" and prior.target(ins) == a
        path, name, raw, template, table = readers[stride]
        native, lsda = body(a), read(fde["lsda"], len(table))
        dests = [0x64df480, 0x45a0ec, 0x479cce0, inner, grow, ctor, drop, 0x64df4a0, 0x9385ec,
                 0x4891b10, 0x64df498, 0x64df4a0, 0x63f0a50, row, 0x64df4c0, vec, 0x63f0a50, 0x64df4c0]
        fields = [dict(r, destination=d) for r, d in zip(template, dests, strict=True)]
        for r in fields:
            d, role = r["destination"], r["role"]
            if r["kind"] == 9:
                assert links[d] == SLOTS[role]
                r["pointee"] = links[d]
            elif r["kind"] == 2:
                assert read(d, len(role)) == role.encode()
            elif d != 0x63f0a50:
                assert d in fdes
        ops = [(i.mnemonic, i.op_str) for i in prior.insns(body(drop), drop)]
        required = {16: [("shl", "rsi, 4")], 96: [("shl", "rcx, 5"), ("lea", "rsi, [rcx + rcx*2]")],
                    112: [("imul", "rsi, rcx, 0x70")]}
        assert all(op in ops for op in required[stride]), ops
        assert ("mov", "r9d, 0x38") in [(i.mnemonic, i.op_str) for i in prior.insns(body(links[grow]), links[grow])]
        metrics = check(a, raw, fields, table, native, lsda)
        cfi = target_frames[a, a+976]
        local = frames(path, {(0, 976)})
        assert len(cfi)>1 and local and all(v == cfi for _, v in local)
        helpers = []
        for j in (2, 3, 4, 5, 6, 9, 13, 15):
            r = fields[j]
            d = r.get("pointee", r["destination"])
            symbol = r["symbol"].removeprefix(".text.")
            if symbol not in defs:
                helpers.append(dict(start=d, role=r["role"], unavailable=True))
                continue
            _, obj, sym = defs[symbol]
            sec = obj.get_section(sym["st_shndx"])
            x, y = sec.data(), body(d)
            assert sym["st_size"] == len(x)
            h = dict(start=d, role=r["role"], source_size=len(x), target_size=len(y),
                     source_sha256=sha(x), target_sha256=sha(y))
            if len(x) == len(y):
                rel = obj.get_section_by_name(".rela"+sec.name)
                offsets = []
                for q in rel.iter_relocations():
                    assert q["r_info_type"] in (2, 4, 9)
                    offsets.append(q["r_offset"])
                mask = {o+i for o in offsets for i in range(4)}
                h.update(offsets=offsets, differences=[i for i in range(len(y)) if i not in mask and x[i]!=y[i]])
            helpers.append(h)
        print(hex(a), hex(parent), hex(site), stride, metrics["raw_equal_bytes"], "raw",
              metrics["equal_non_relocation_bytes"], "fixed", len(cfi)-1, "CFI rows", len(lsda), "LSDA")
        for i in range(976+len(table)+1):
            bad, broken = bytearray(native), bytearray(lsda)
            if i < 976:
                bad[i] ^= 1
            elif i == 976+len(table):
                bad.pop()
            else:
                broken[i-976] ^= 1
            try:
                check(a, raw, fields, table, bad, broken)
            except AssertionError as e:
                assert str(e) in ("instruction", "extent", "destination", "exception table")
                rejected += 1
            else:
                raise AssertionError("accepted corruption")
        rows.append(dict(start=a, end=a+976, fde=fde["fde"], caller=parent, site=site, stride=stride,
                         symbol=name, relocations=fields, lsda=fde["lsda"], lsda_hex=table.hex(), cfi=cfi,
                         source_body_sha256=sha(raw), target_body_sha256=sha(native), source_offset=0,
                         comparison=metrics, helpers=helpers))
        assert not blob or raw == blob
        blob = raw
    print(rejected, "controls rejected, five FDEs, three monomorphizations, one distinct code section")
    return blob, dict(target_sha256=prior.SHA, records=rows)


def main():
    mode, out = sys.argv[1:]
    assert mode in ("--record", "--register", "--check")
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    assert BIN.read_bytes() == raw and DOC.read_bytes() == record
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    windows = []
    for i, row in enumerate(doc["records"]):
        a, end = row["start"], row["end"]
        w = dict(id=f"node115-nested-user-map-reader-{a:x}", component="foundation", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"L1Map User nested MessagePack visit_map, inner stride {row['stride']} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO foundation visitor probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, MessagePack reader edges and decoded CFI, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        assert hits == [w] or (mode == "--register" and not hits)
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/fp-foundation.json", evidence=pins)
    else:
        assert pins.items() <= reg["evidence_sha256"].items()


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
