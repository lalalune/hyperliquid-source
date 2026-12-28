"""RE-001 #3929. ABCI nested response MessagePack FDE in the unassigned S3 residual."""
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
from replay import frames, stable_names
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
ROOT = 0x54835f0
DATA = {0x459fa4: b"user", 0x929ae0: b"res", 0x935ee7: b"Address"}
CALL = {0x57ce100: "write_map_len", 0x57ceba0: "write_array_len", 0x57cf860: "write_str",
        0x52f7bf0: "serialize_newtype_struct", 0x59229a0: "Opaque",
        0x5963650: "finish_grow", 0x5963a10: "do_reserve_and_handle"}
DESTS = {ROOT: [0x57ce100, 0x57ceba0, 0x459fa4, 0x57cf860, 0x935ee7, 0x52f7bf0,
                0x929ae0, 0x57cf860, 0x59229a0, 0x5963650, 0x5963a10]}
PATHS = {ROOT: [(0x531bff0, 0x531c0a8, 0x531e200), (0x531bff0, 0x531c1c9, 0x531e200),
                (0x531e200, 0x531e718, ROOT), (0x531e200, 0x531e959, ROOT), (0x531e200, 0x531eb8e, ROOT)]}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 — What serializes each nested ABCI response?', '', '- Component abci, Linux x86-64 node #115, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '- Reference `68dbf2dc5f`. Static comparison of one first-party struct', '  serializer in the unattributed S3 residual. All addresses are ELF VAs.', '  The observed fields and branch structure support a layout witness.', '  Exact source types and the inner response encoding remain open.', '', '## Reproduce', '', 'From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e,', 'LLVM 22.1.2), GNU readelf 2.42, Capstone 5.0.7, pyelftools 0.33 and', 'the cached locked dependencies, use fresh output directories.', '', '```sh', 'p=research/work-items/RE-001-node115-abci-nested-response', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for out in work/nested-response-a work/nested-response-b; do', '    python3 -B "$p/check.py" --check "$out" >"$out.log"', '    diff -u "$p/offline.log" "$out.log"', 'done', 'python3 tools/byte_window_overlaps.py', '```', '', 'Initial capture used `--record` followed by `--register`. The checker', 'compares the compiled symbol and records, normalizing unstable compiler', 'symbol suffixes via the runtime-config-rmp replay helper. No target or', 'probe execution. The two output directories reproduced the same symbol', 'bytes, relocation roles, frame rows, helper comparisons and stdout.', '', '## Evidence', '', 'The .text range [0x54835f0,0x5483849) is one complete FDE without LSDA.', 'RE-017-abci-result-digest-115 identifies the response collection route.', 'The checker traces 0x531bff0 through calls at 0x531c0a8 and 0x531c1c9', 'to 0x531e200. The latter calls this writer at 0x531e718, 0x531e959', 'and 0x531eb8e. The two loop increments at 0x531e971 and 0x531eba6', 'advance r15 by 64. This sample establishes use in the ABCI result', 'path without assuming exclusive use.', '', 'The writer chooses map or array length 2 (calls at 0x5483624 and', '0x5483656). The key and type references are', '', '| Site | Target | Bytes |', '| --- | --- | --- |', '| 0x548366d | 0x459fa4 | user |', '| 0x5483696 | 0x935ee7 | Address |', '| 0x5483707 | 0x929ae0 | res |', '', 'At 0x548368b the writer compares byte +40 to 1. It passes +41 to', 'the newtype serializer at 0x52f7bf0 on the present path. The second', 'field passes the record base to 0x59229a0. The independent Rust', 'derive uses Option<Address> with a 20-byte newtype and a 40-byte', 'opaque payload. Its five words only maintain the helper boundary.', 'Their serialization is a stand-in and carries no semantic claim.', '', '## Implementation and limits', '', '`build.sh` uses the locked RE-006-node115-orderbook-twap-writers', 'harness dependencies. As in RE-001-node115-row-pair-elements, it', 'builds temporary copies of licensed rmp 0.8.14 and rmp-serde 1.3.0,', 'exposes FallibleWriter and separates tuple and dynamic header inlining.', 'The probe uses ThinLTO, opt-level 3, overflow checks, four codegen', 'units, import limit 100 and the extra codegenprepare pass. An exploratory', 'four-unit build without that pass had the correct length but disagreed', 'at offsets 479, 483 and 484 in the finish_grow result test. The', 'buffered sibling at 0x5483230 also failed (603 versus 664 bytes).', '', '`objects.bin` is the unmodified rustc symbol. `records.json` retains', 'the target and source hashes, raw differences and all 11 displacement', 'fields. Raw equality is 564/601 and fixed equality is 557/557. The', 'three PC32 literals match independently. Resolve these and eight PLT32', 'calls with their observed destinations and addend -4 for 601/601.', 'All 16 decoded CFI rows agree after PC rebasing and whitespace', 'normalization. Single-byte flips at all positions and truncation by', 'one are rejected (602/602). No vtable or indirect call in this extent.', '', 'The seven helper destinations are outside credit. Five have different', 'lengths, including 544 versus 547 for the result serializer. The two', 'allocation helpers agree on fixed bytes only in this check. Whole-ELF', 'linkage and helper unwind remain open. No gate requested. Next resolve', "the buffered serializer's map-header inlining and its 0x5922bd0 call."]

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['54338c74f6e8d01a3389f9917bedb41411da54198ba83f16145fd0bd08d7e4d1  README.md', '4b7d4be736fc1c5cf87498e4aca183c91ef01cd82239f60264301c576525ef29  pair.rs', '0585de00ed7929074996dcfdc8f73c27bc4cd807fd92a27941cc1b2b285db9b2  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'f04c7e333d6cdaa2880a51d90d27cf9733ccc0e01139a22382c2f4c2c41a21ae  objects.bin', '7b86c64635b72b86384c65199da1580187728452759014060f535b8f7b57bd91  records.json', '584f8eabd36666540204031ffc32666870bbd63e46be576190e306f0644f023e  offline.log']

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
    targets = dict(frames(prior.NODE, {(a, fdes[a]["end"]) for a in PATHS}))
    rows, blob, helpers, rejected = [], b"", {}, 0
    for a, dests in DESTS.items():
        bound = {}
        directory = "rsp-probe"
        defs = {}
        for path in (out / directory).glob("seq.seq.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym.name:
                    defs[sym.name] = (path, obj, sym)
        fde = fdes[a]
        n = fde["end"]-a
        assert fde["section"] == ".text" and fde["lsda"] is None
        assert ledger[a] == fde["end"] == 0x5483849
        def insns_at(base):
            return {i.address: i for i in prior.insns(read(base, fdes[base]["end"]-base), base)}
        row = insns_at(ROOT)
        assert fde["fde"] == 16266816
        outer = insns_at(0x531e200)
        for site in (0x531e971, 0x531eba6):
            assert outer[site].mnemonic == "add" and outer[site].op_str == "r15, 0x40"
        assert row[0x548368b].op_str == "byte ptr [r15 + 0x28], 1"
        assert row[0x5483692].op_str == "r8, [r15 + 0x29]"
        for pc, dest in [(0x548366d, 0x459fa4), (0x5483696, 0x935ee7), (0x5483707, 0x929ae0)]:
            assert row[pc].mnemonic == "lea" and prior.target(row[pc]) == dest
        tag = "Serialize for Nested"
        key = "Nested$GT$9serialize"
        name, = [s for s in defs if key in s and defs[s][2]["st_size"] == n]
        path, obj, sym = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        assert sym["st_value"] == 0 and len(raw) == sym["st_size"] == n, (name, len(raw), n)
        assert not obj.get_section_by_name(".gcc_except_table."+name)
        table = lsda = b""
        rel = obj.get_section_by_name(".rela"+sec.name)
        fields = []
        for r, dest in zip(rel.iter_relocations(), dests, strict=True):
            ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
            k, off = r["r_info_type"], r["r_offset"]
            assert r["r_addend"] == -4 and raw[off:off+4] == bytes(4)
            field = dict(offset=off, width=4, kind=k, addend=-4, destination=dest, symbol=ref.name)
            if dest in CALL:
                if not ref.name:
                    field["symbol"] = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                assert k == 4 and CALL[dest] in field["symbol"] and dest in fdes
                assert bound.setdefault(dest, field["symbol"]) == field["symbol"]
            else:
                assert k == 2 and dest in DATA
                if ref.name:
                    _, owner, text_sym = defs[ref.name]
                    literal = owner.get_section(text_sym["st_shndx"]).data()
                    assert text_sym["st_value"] == 0
                else:
                    literal_sec = obj.get_section(ref["st_shndx"])
                    field["symbol"] = literal_sec.name
                    literal = literal_sec.data()
                assert literal == read(dest, len(DATA[dest])) == DATA[dest]
                field["literal"] = literal.decode()
            fields.append(field)
        native = read(a, n)
        metrics = check(a, raw, fields, table, native, lsda)
        placed = bytearray(raw)
        for r in fields:
            off = r["offset"]
            struct.pack_into("<i", placed, off, r["destination"]-4-a-off)
        assert placed == native
        print(hex(a), n, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"], "fixed")
        item = dict(start=a, end=a+n, fde=fde["fde"], lsda=fde["lsda"], lsda_hex=table.hex(),
                    symbol=name, relocations=fields,
                    source_body_sha256=sha(raw), target_body_sha256=sha(native), comparison=metrics)
        cfi = targets[a, a+n]
        local_frames = frames(path, {(0, n)})
        assert len(cfi) > 1 and local_frames and all(rows_ == cfi for _, rows_ in local_frames)
        print(tag, len(cfi)-1, "equal CFI rows")
        for parent, site, target in PATHS[a]:
            ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == site]
            assert ins.mnemonic == "call"
            assert prior.target(ins) == target
        for i in range(n+len(table)+1):
            bad, broken = bytearray(native), bytearray(lsda)
            if i == n+len(table):
                bad.pop()
            elif i >= n:
                broken[i-n] ^= 1
            else:
                bad[i] ^= 1
            try:
                check(a, raw, fields, table, bad, broken)
            except AssertionError as e:
                assert str(e) in ("instruction", "destination", "extent", "exception table")
                rejected += 1
            else:
                raise AssertionError("accepted corruption")
        item.update(tag=tag, source_offset=len(blob), edges=PATHS[a], cfi=cfi)
        rows.append(item)
        blob += raw
        helpers[directory] = {}
        assert len(set(bound.values())) == len(bound)
        for dest, symbol in bound.items():
            _, obj, sym = defs[symbol]
            sec = obj.get_section(sym["st_shndx"])
            x, y = sec.data(), read(dest, fdes[dest]["end"]-dest)
            h = dict(role=CALL[dest], source_size=len(x), target_size=len(y),
                     source_sha256=sha(x), target_sha256=sha(y))
            if len(x) == len(y):
                fields = []
                for q in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
                    assert q["r_info_type"] in (2, 4, 9)
                    fields.append(q["r_offset"])
                mask = {o+i for o in fields for i in range(4)}
                h.update(offsets=fields, differences=[i for i in range(len(x)) if i not in mask and x[i]!=y[i]])
            helpers[directory][hex(dest)] = h
            print(hex(dest), CALL[dest], len(x), len(y), len(h["differences"]) if "differences" in h else "extent")
    print(rejected, "mutations rejected, one FDE, no helper credit")
    return blob, dict(target_sha256=prior.SHA, records=rows, helpers=helpers)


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
        shape = "ABCI user/res"
        w = dict(id=f"node115-abci-nested-response-{a:x}", component="abci", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} MessagePack {shape} pair probe ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO rmp-serde serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, three calls in the ABCI row writer, three literals, decoded CFI and no LSDA, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        assert hits == [w] or (mode == "--register" and not hits)
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/fp-abci.json", evidence=pins)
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
