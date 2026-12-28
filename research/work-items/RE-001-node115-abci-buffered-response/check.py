"""RE-001 #3929. Buffered ABCI nested response MessagePack FDE in the unassigned S3 residual."""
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
ROOT = 0x5483230
DATA = {0x935ee7: b"Address"}
CALL = {0x52f15d0: "serialize_newtype_struct", 0x5922bd0: "Opaque",
        0x5963a10: "do_reserve_and_handle"}
DESTS = {ROOT: [0x935ee7, 0x52f15d0, 0x5922bd0, 0x5922bd0] + [0x5963a10]*6}
SITES = (0x531e68e, 0x531e889, 0x531e9cd, 0x531ea3e, 0x531eb1d)
PATHS = {ROOT: [(0x531bff0, 0x531c0a8, 0x531e200), (0x531bff0, 0x531c1c9, 0x531e200),
                *((0x531e200, site, ROOT) for site in SITES)]}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 — Buffered ABCI response writer at 0x5483230', '', 'Component abci. Linux x86-64 node #115 SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference 9f15b1b44e. This checks one unattributed S3 extent and', 'reuses the independent [response model](../RE-001-node115-abci-nested-response/pair.rs).', 'The question is whether the same model also accounts for the Vec writer.', '', '## Reproduce', '', 'From the repository root on Linux x86-64 with cached locked dependencies,', 'rustc 1.95.0 (59807616e, LLVM 22.1.2), readelf 2.42, Capstone 5.0.7 and', 'pyelftools 0.33, run these offline checks in fresh output directories.', '', '```sh', 'p=research/work-items/RE-001-node115-abci-buffered-response', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for out in work/buffered-a work/buffered-b; do', '    python3 -B "$p/check.py" --check "$out" >"$out.log"', '    diff -u "$p/offline.log" "$out.log"', 'done', 'python3 tools/byte_window_overlaps.py', '```', '', 'Initial capture used --record then --register. No target or probe execution.', '[build.sh](build.sh) uses the RE-006 orderbook TWAP harness lockfile,', 'temporary copies of rmp 0.8.14 and rmp-serde 1.3.0, public FallibleWriter', 'visibility and inline hints on both container headers and marker handling.', 'ThinLTO uses eight codegen units, opt-level 3, overflow checks, import', "limit 100 and codegenprepare. The direct writer's build emitted only 603", 'bytes here. Combining the two markers explicitly gave 670 bytes and', 'cached the named flag. Keeping the vendor branches separate with the', 'new inline hints gave 598 bytes at six units and 664 at eight.', '', '## Evidence', '', 'ELF VAs throughout. The .text FDE at 0xf835c8 covers', '[0x5483230, 0x54834c8) with no LSDA. The ABCI collection route in', 'RE-017-abci-result-digest-115 includes 0x531bff0. Calls at 0x531c0a8', 'and 0x531c1c9 reach 0x531e200. All five direct calls from that FDE to', 'this writer occur at 0x531e68e, 0x531e889, 0x531e9cd, 0x531ea3e and', '0x531eb1d. Increments at 0x531e8a1 and 0x531ea56 advance r12 by 64.', '', 'The byte at serializer offset 27 selects 0x82 or 0x92. Named mode', 'stores `user` at 0x5483295 and `res` at 0x5483351 and 0x5483356 as', 'little-endian immediates. The comparison at 0x54832ae tests row byte', '40 for zero. The present path passes row+41 and the seven-byte', '`Address` literal at 0x935ee7 to 0x52f15d0. Both paths to the result', 'serializer (0x54832f6 and 0x5483369) call 0x5922bd0. This supports', 'the same optional address and opaque result layout seen at 0x54835f0.', "The Rust model's 20-byte address and five-word payload witness this", 'layout. Exact private types and result semantics remain unresolved.', '', '## Comparison and limits', '', '[objects.bin](objects.bin) holds the unchanged compiler symbol.', '[records.json](records.json) retains hashes, raw differences, caller', 'edges, CFI and each placement. Raw equality is 632/664 and all 624', 'fixed bytes match. One PC32 literal and nine PLT32 calls occupy ten', 'four-byte fields with addend -4. Placing them at observed destinations', 'reproduces 664/664. All 14 decoded CFI rows agree after PC rebasing', 'and whitespace normalization. The checker rejects a bit flip in every', 'byte and a one-byte truncation (665 controls). Replay normalizes', 'compiler symbol suffixes using the runtime-config-rmp helper.', '', 'No vtable or indirect call appears in the extent. The six reserve', 'calls reach 0x5963a10 (142 bytes, zero fixed differences). The address', 'helper differs in length (560 vs 219) and the opaque result helper', 'differs (421 vs 1267). No helper, helper unwind, final link or gate', 'credit. Next identify the result variants in 0x5922bd0.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['7985885a946d8a94a0c7ff0b556c7159d2bd105084a8673d4e266d6fa3b77516  README.md', '2559efdf94b1d340d0ea0af3e37f152920820b805fbc4115cfb32fdab7140ed0  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'ecedcde7cd47e4eb5ab085d139d545bdece00086a01a100ee648618ed1c52558  objects.bin', '28c7febf5d064ec073fbfd4ab16d9ac9d10f553d50e549580504cf6830755f7f  records.json', '2360f7b4d0479cc5b8b22e3ec49410a0432576ce15dd6e631c4e248d774b447d  offline.log']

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
        directory = "buffered"
        defs = {}
        for path in (out / directory).glob("seq.seq.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym.name:
                    defs[sym.name] = (path, obj, sym)
        fde = fdes[a]
        n = fde["end"]-a
        assert fde["section"] == ".text" and fde["lsda"] is None
        assert ledger[a] == fde["end"] == 0x54834c8
        def insns_at(base):
            return {i.address: i for i in prior.insns(read(base, fdes[base]["end"]-base), base)}
        row = insns_at(ROOT)
        assert fde["fde"] == 0xf835c8
        outer = insns_at(0x531e200)
        assert tuple(pc for pc, i in outer.items() if i.mnemonic == "call" and prior.target(i) == ROOT) == SITES
        for site in (0x531e8a1, 0x531ea56):
            assert outer[site].mnemonic == "add" and outer[site].op_str == "r12, 0x40"
        assert row[0x54832ae].op_str == "byte ptr [rsi + 0x28], 0"
        assert row[0x54832b4].op_str == "r8, [rsi + 0x29]"
        assert prior.target(row[0x54832b8]) == 0x935ee7
        assert read(0x5483295 + 3, 4) == b"user"
        assert read(0x5483356 + 4, 2) + read(0x5483351 + 4, 1) == b"res"
        tag = "Buffered Serialize for Nested"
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
        w = dict(id=f"node115-abci-buffered-response-{a:x}", component="abci", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} MessagePack {shape} pair probe ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO rmp-serde serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, five calls in the ABCI row writer, two immediate keys, Address literal, decoded CFI and no LSDA, equal-size compiler symbol",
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
