"""RE-001 #3929. Spot token writers in the unassigned S3 residual."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(Path("research/work-items") / "RE-001-node115-genesis-account-cleanup"))
sys.path.insert(0, "research/work-items/RE-001-node115-runtime-config-rmp")
from replay import frames, stable_names, check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
OWNED, FALLIBLE = 0x5a29060, 0x5a28c40
HEX, HEX_BODY = 0x64e4d08, 0x2eabb50
FROZEN = 0x5ab08e0
TEXT = {0x93a355: b"frozen_users", 0x4592b8: b"deployer", 0x45a1e4: b"spec", 0x93a2e8: b"spots",
        0x93a2ed: b"deploy_time", 0x459f78: b"Time", 0x93a2f8: b"deploy_gas_wei"}
CALL = {0x52ca1d0: "collect_seq", 0x5963650: "finish_grow", 0x5963a10: "do_reserve_and_handle"}
TAIL = [0x5aadb30, 0x5aae6d0, 0x5aae350, 0x5aaf120, 0x5ab0db0, 0x5aaf370, 0x5ab05b0, 0x5aafb70]
FALL_TAIL = [0x5aafec0, 0x5aae800, 0x5aae940, 0x5ab0460, 0x5ab0400, 0x5ab0840, 0x5ab08e0, 0x5ab0040]
for tag, addresses in [
        ("write_map_len", [0x57cdfd0, 0x57ce100]), ("write_array_len", [0x57cee80, 0x57ceba0]),
        ("write_str", [0x57cf5d0, 0x57cf860]), ("collect_seq", [0x52cfd70, 0x52949e0]),
        ("TokenSpec", [0x5a29520, 0x5a297f0]), ("5timed", [0x52f9680, 0x52fd6d0]),
        ("write_uint", [0x57cfd20, 0x57d00b0]), ("5field", TAIL + FALL_TAIL)]:
    CALL.update(dict.fromkeys(addresses, tag))
CASES = [
    (OWNED, 1211, "owned",
     [0x57cdfd0, 0x57cee80, HEX, 0x57cf5d0, 0x5a29520, 0x52cfd70, 0x93a2ed,
      0x57cf5d0, 0x459f78, 0x52f9680, 0x93a2f8, 0x57cf5d0, 0x57cfd20]
     + TAIL + [0x5963a10]*7, [0x52fbefb]),
    (FALLIBLE, 1052, "fallible",
     [0x57ce100, 0x57ceba0, 0x4592b8, 0x57cf860, HEX, 0x57cf860, 0x45a1e4, 0x57cf860,
      0x5a297f0, 0x93a2e8, 0x57cf860, 0x52949e0, 0x93a2ed, 0x57cf860, 0x459f78,
      0x52fd6d0, 0x93a2f8, 0x57cf860, 0x57d00b0] + FALL_TAIL + [0x5963650, 0x5963a10],
      [0x52fbd8b, 0x52fbdc9, 0x52fbecd]),
    (FROZEN, 319, "fallible frozen_users", [0x93a355, 0x57cf860, 0x52ca1d0, 0x5963650, 0x5963a10],
     [0x5a28f35])]


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · TokenInfo MessagePack writers and frozen users', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference c4898211e5. Which spot token record do the two serializer', 'arms at 0x52fbca0 write, and what happens to the freeze privilege?', '', '## Evidence', '', 'Three complete .text FDEs with empty attribution in the S3 residual.', 'Addresses are ELF VAs with exclusive ends. The counts come from the', 'raw post-ThinLTO bodies in objects.bin, in table order.', '', '| Start | End | Sink | Bytes | Raw equal | Fixed equal | Fields | CFI rows |', '|---|---|---|---:|---:|---:|---:|---:|', '| 0x5a29060 | 0x5a2951b | owned Vec | 1211 | 1110 | 1099 | 28 | 16 |', '| 0x5a28c40 | 0x5a2905c | fallible writer | 1052 | 947 | 936 | 29 | 16 |', '| 0x5ab08e0 | 0x5ab0a1f | fallible frozen_users | 319 | 299 | 299 | 5 | 18 |', '', 'The common parent calls the first at 0x52fbefb and the second at', '0x52fbd8b, 0x52fbdc9 and 0x52fbecd. The second calls the third at', '0x5a28f35. The probe resolves the latter relocation to the actual', 'field symbol in the same build. The third loads frozen_users from', '0x93a355, tests the dword at the field base for 1 at 0x5ab0920', 'and tail jumps at 0x5ab0937 to 0x52ca1d0 for the set at +8. The', 'other path writes MessagePack nil. The owned counterpart 0x5ab05b0', 'has the same tag test at 0x5ab0603.', '', 'The fallible parent references deployer, spec, spots, deploy_time and', 'deploy_gas_wei. The owned parent has inline deployer and spec bytes.', 'Both reach the same hex formatting slot at 0x64e4d08 in .got with', 'R_X86_64_RELATIVE addend 0x2eabb50. Their last eight calls correspond to', 'deploy_gas_token, evm_contract, full_name, seeded_usdc,', 'non_circulating_users, deployer_trading_fee_share, frozen_users and', 'annotation. Annotation is omitted when absent. These calls, offsets and', 'keys tie all three windows to assets through the', '[TokenInfo fields](../RE-004-node115-token-info-writers/) and', '[owned serializers](../RE-004-i3908-assets-token-info-serializers-wave1/).', 'The count is 12 or 13. It does not depend on whether the set is present.', '', '## Reconstruction', '', "replies.rs adapts the repository's RE-004-node115-token-info-writers", 'types. An unconditional BTreeSet placed annotation at +0x60, versus', '+0x80 in both targets, and shared the writer of non_circulating_users.', 'A separate optional set resolved those offsets. To keep both non-set', 'tags valid in this model the final source uses the three cases from', '[the freeze reconstruction](../RE-004-i3908-b11-spendable-freeze-and-collect/)', 'with explicit field order and a checked 0x158 stride. The names of the', 'non-set states are inferred. These writers alone distinguish only tag 1.', 'The comparison establishes neither the original source representation', 'nor the validity of any other tag. A separate hex_text rlib retains the', 'GOT call. Dynamic newtype roots retain the Time name and length in', 'both specializations. Only the eight final fields use an out-of-line', 'generic field writer.', '', '## Replay', '', 'From the repository root with rustc 1.95.0, pyelftools, Capstone,', 'GNU readelf and the locked offline dependencies of the RE-006 TWAP probe.', '', '```sh', 'p=research/work-items/RE-001-node115-token-info-writers-dual', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 "$p/check.py" --check work/token64a >work/token64a.out', 'python3 "$p/check.py" --check work/token64b >work/token64b.out', 'diff -u "$p/offline.log" work/token64a.out', 'diff -u work/token64a.out work/token64b.out', '```', '', 'Initial capture used --record in two build directories and compared', 'both objects.bin and records.json before --register. build.sh builds', 'the existing harness, compiles the repository hex_text source separately', 'and retains compiler objects with no final link of the probe. No target', 'execution. check.py checks the target hash, ledger, full FDEs, callers,', 'symbol lengths and 50 interpreted unwind rows after normalizing row PCs', 'and whitespace. No LSDA for the three entries. It flips one bit at', 'each byte position in each native body and rejects a one-byte truncation', 'of each, for 2,585 rejected controls. Only the 62 compiler PC32, PLT32', 'and GOTPCREL operands of width four with addend -4 are excluded. Every', 'linked destination is checked, including the GOT slot and its pointee.', '', '## Limits', '', '2,356 of 2,582 bytes agree raw, and 2,334 of 2,334 agree outside', 'relocations. No raw-equal whole body. Helpers in records.json are', 'diagnostic only. All 15 other terminal field calls agree outside their', 'own relocation sites. The helper at 0x5aaf370 has a PC32 addend of', '6 at +61. Helper destination closure remains open. In particular the', 'local set collector is 1,204 versus 701 bytes, and both Time helpers', 'are 189 versus 172. The other size gaps are in offline.log. No extra', 'credit for those callees, the GOT pointee, the common parent, other', 'monomorphizations, raw unwind bytes, data or whole-ELF identity.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['29bc3f62a44a74ade90a1762a22fbf894b11369713e640f590953327450047a1  README.md', 'dfd552ffdb0c14a592d398f0e02a4f20715fbd4417d3824a1b4163fa65bcfc0e  replies.rs', 'a8491c3b4250cc57ab3db45a891ab489cea2cff60a000630e206249664b56f84  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '6a6813f42dc8360ce45a210f5de68d50d6ee8d6dd84e48b0234ca19ddb84a4ae  records.json', '80ba80da2af02552b4c1426d13de770da4fb12ffad143d8c8f6d12a423053698  objects.bin', 'c016a8a283a0c9ac4f7eeb27edc84adc52f55f060a650bfbb1717d9cd41d5f8e  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def run(out):
    image = prior.NODE.read_bytes()
    assert sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("Linux AMD64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    with (Path("research/work-items") / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(f, delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    subprocess.run(["bash", HERE / "build.sh", out], check=True)

    rows, blob = [], b""
    target_frames = dict(frames(prior.NODE, {(a, fdes[a]["end"]) for a, *_ in CASES}))
    got = elf.get_section_by_name(".got")
    assert got["sh_addr"] <= HEX <= got["sh_addr"] + got["sh_size"] - 8
    slot, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == HEX]
    assert slot["r_info_type"] == 8 and slot["r_addend"] == HEX_BODY and HEX_BODY in fdes
    assert read(0x5ab0603, 3) == bytes.fromhex("833a01")
    assert b"deployer" in read(OWNED, 1211) and b"spec" in read(OWNED, 1211)
    helpers = {}
    for a, expected, sink, dests, edge in CASES:
        edges = [(FALLIBLE if a == FROZEN else 0x52fbca0, site, a) for site in edge]
        fde = fdes[a]
        n = fde["end"] - a
        assert n == expected
        assert fde["section"] == ".text" and not fde["lsda"] and ledger[a] == a+n
        native = read(a, n)
        for parent, site, target in edges:
            ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == site]
            assert ins.mnemonic == "call" and prior.target(ins) == target
        for location, literal in TEXT.items():
            assert read(location, len(literal)) == literal
        defs = {}
        for path in (out / "tokens").glob("replies.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym.name:
                    defs[sym.name] = (path, obj, sym)
        token = "replies5field" if a == FROZEN else "replies..TokenInfo$u20"
        name, = [k for k in defs if token in k
                 and defs[k][2]["st_size"] == n]
        path, obj, sym = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        assert len(raw) == n and sym["st_value"] == 0
        assert obj.get_section_by_name(".gcc_except_table."+name) is None
        rel = obj.get_section_by_name(".rela"+sec.name)
        fields = []
        for r, dest in zip(rel.iter_relocations(), dests, strict=True):
            ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
            k, off = r["r_info_type"], r["r_offset"]
            assert r["r_addend"] == -4 and raw[off:off+4] == bytes(4)
            field = dict(offset=off, width=4, kind=k, addend=-4, destination=dest, symbol=ref.name)
            symbol = ref.name or obj.get_section(ref["st_shndx"]).name
            field["symbol"] = symbol
            if dest in TEXT:
                owner = obj
                if ref["st_shndx"] == "SHN_UNDEF":
                    _, owner, ref = defs[ref.name]
                data = owner.get_section(ref["st_shndx"])
                pos = ref["st_value"]
                assert k == 2 and data.data()[pos:pos+len(TEXT[dest])] == TEXT[dest]
                field.update(section=data.name, literal=TEXT[dest].decode())
            elif dest == HEX:
                assert k == 9 and "to_hex_raw" in symbol
                field.update(pointee=HEX_BODY)
            else:
                assert k == 4 and CALL[dest] in symbol and dest in fdes
                if dest != FROZEN and dest not in helpers:
                    _, other, callee = defs[symbol.removeprefix(".text.")]
                    code = other.get_section(callee["st_shndx"])
                    size = fdes[dest]["end"] - dest
                    x, y = code.data(), read(dest, size)
                    assert len(x) == callee["st_size"]
                    h = dict(start=dest, role=CALL[dest], source_size=len(x), target_size=size,
                             source_sha256=sha(x), target_sha256=sha(y))
                    if len(x) == size:
                        rr = other.get_section_by_name(".rela"+code.name)
                        sites, addends = [], []
                        for q in rr.iter_relocations():
                            assert q["r_info_type"] in (2, 4, 9)
                            if q["r_addend"] != -4:
                                assert (dest, q["r_info_type"], q["r_offset"], q["r_addend"]) == (0x5aaf370, 2, 61, 6)
                            addends.append(q["r_addend"])
                            sites.append(q["r_offset"])
                        mask = {o+i for o in sites for i in range(4)}
                        h.update(offsets=sites, addends=addends, differences=[i for i in range(size) if i not in mask and x[i] != y[i]])
                    helpers[dest] = h
                    print(hex(dest), CALL[dest], len(x), size, len(h["differences"]) if "differences" in h else "extent")
            fields.append(field)
        if a == FROZEN:
            assert rows[1]["relocations"][25]["symbol"].removeprefix(".text.") == name
            assert read(0x5ab0920, 3) == bytes.fromhex("833a01")
            assert read(0x5ab0937, 1) == b"\xe9"
        metrics = check(a, raw, fields, b"", native, b"")
        cfi = target_frames[a, a+n]
        local_frames = frames(path, {(0, n)})
        assert len(cfi) > 1 and local_frames and all(rows_ == cfi for _, rows_ in local_frames)
        print(hex(a), n, sink, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"],
              "fixed", len(cfi)-1, "CFI rows")
        for i in range(n+1):
            bad = bytearray(native)
            if i == n:
                bad.pop()
            else:
                bad[i] ^= 1
            try:
                check(a, raw, fields, b"", bad, b"")
            except AssertionError as e:
                assert str(e) in ("instruction", "destination", "extent")
            else:
                raise AssertionError("accepted negative")
        rows.append(dict(start=a, end=a+n, fde=fde["fde"], symbol=name, relocations=fields,
                         source_body_sha256=sha(raw), target_body_sha256=sha(native), comparison=metrics,
                         source_offset=len(blob), edges=edges, cfi=cfi, sink=sink))
        blob += raw
    print("2585 negatives rejected, three complete FDEs only")
    return blob, dict(target_sha256=prior.SHA, records=rows, helpers=list(helpers.values()))


def main():
    mode, out = sys.argv[1:]
    assert mode in ("--record", "--register", "--check")
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    assert BIN.read_bytes() == raw and stable_names(DOC.read_bytes()) == stable_names(record)
    record = DOC.read_bytes()
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    windows = []
    for i, row in enumerate(doc["records"]):
        a, end = row["start"], row["end"]
        w = dict(id=f"node115-token-info-writers-dual-{a:x}", component="assets", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"Spot TokenInfo, {row['sink']} MessagePack Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO TokenInfo serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, rmp-serde caller edges and decoded CFI, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        assert hits == [w] or (mode == "--register" and not hits)
        windows.append(w)
    if mode == "--register":
        for w in windows:
            upsert_windows([w], shard=f"research/byte-windows/fp-{w['component']}.json", evidence=pins)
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
