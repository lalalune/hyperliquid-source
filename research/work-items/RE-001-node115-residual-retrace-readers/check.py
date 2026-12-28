"""RE-001 #3929. Connect the 404-byte enum readers to both RetraceLimit visitors."""
from pathlib import Path
import json
import runpy
import sys

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
probe = runpy.run_path(str(ITEMS/"RE-001-node115-residual-retrace/check.py"))
common = probe["common"]
bp, sha, lib = probe["bp"], probe["digest"], probe["lib"]
CASES = [(0x2d13840, 0x17b1fc0, 0x17b2093, 0x17c0230), (0x2d13930, 0x17b53f0, 0x17b54c3, 0x17f3ed0)]


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 — RetraceLimit in the 404-byte MessagePack readers', '', 'Orderbook, static Linux x86-64 node #115, artifacts/node/115/hl-node,', 'SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'Base 8310eb9258. Two empty-attribution FDEs from residual-ledger-s3.', 'ELF virtual addresses with exclusive ends. No gate request.', '', '## Observations', '', '| Visitor | Caller | Site | Px reader |', '| --- | --- | --- | --- |', '| 0x2d13840..0x2d13926 | 0x17b1fc0 | 0x17b2093 | 0x17c0230 |', '| 0x2d13930..0x2d13a16 | 0x17b53f0 | 0x17b54c3 | 0x17f3ed0 |', '', 'Both call the field reader at 0x195ba50. Calls at 0x195be71 and', '0x195befb reach 0x2d12dd0. The call at 0x195bf26 reaches 0x2d12ea0.', "These tag handlers match the probe's visit_bytes and visit_str.", 'The visitors pass Px from 0x5f4208 and Decibps from 0x60e186 to the', 'two payload paths. The latter uses the shared 0x17c0c10 reader.', 'The verifier checks both literals in the objects and the capture.', '', '## Interpretation and controls', '', 'This supports the derived RetraceLimit visitor with Pct(Decibps)', 'and Px in RE-001-node115-residual-retrace. Both 404-byte caller', 'functions agree on 368/368 bytes outside fields and each object', 'calls the selected visitor symbol at the observed offset. The other', "packet's callers measured 432 bytes in the capture. The six distinct", 'helper bodies here also qualify locally, including two 2515-byte Px', 'instances. No caller or helper credit. The allocation of PerpMarket', 'and SpotMarket symbols is conventional. Neither the two identical', 'compiler bodies nor these call relationships uniquely determine it.', '', 'Two ThinLTO links agree. Each visitor matches 210/230 raw and 210/210', 'outside three PLT32 and two PC32 fields of width four with addend -4.', 'All destinations are checked. CFI agrees apart from record links', 'and initial PC, with no LSDA. Changed lengths, exchanged displacements', 'and 460 single-bit mutations fail. comparison.json retains target hex,', 'relocations, comparison results, FDEs and helper measurements.', 'bodies.bin stores the shared unlinked code once for two target ranges.', '', '## Reproduce', '', 'Linux x86-64, Python 3.12, Capstone 5, pyelftools and rustc 1.95.0', '(59807616e). Run from repository root with fresh work directories.', 'The existing MIT harness uses locked offline Cargo, checked overflow,', 'opt-level 3, v0 mangling, ThinLTO and 16 codegen units. The prior', 'primitive Pct(u64) control produces 413-byte visitors. Only objects', 'and static evidence are inspected.', '', '    set -eo pipefail', '    p=research/work-items/RE-001-node115-residual-retrace', '    q=research/work-items/RE-001-node115-residual-retrace-readers', '    (cd "$q" && sha256sum -c MANIFEST.sha256)', '    bash "$p/build.sh" work/retrace-candidate', '    bash research/work-items/RE-001-node115-residual-untriggered/build.sh work/retrace-old original', '    python3 "$p/check.py" work/retrace-candidate work/retrace-old', '    python3 "$q/check.py" work/retrace-candidate | diff -u "$q/offline.log" -', '    python3 tools/byte_window_overlaps.py', '    make verify catalogue-check', '', 'Add --register to the last check.py before make catalogue for', 'initial registration. Transitive references, caller and helper CFI,', 'vtables, linked data and runtime behavior remain open. Next check', 'the market-specific field order in 0x1bdfae0 and 0x19879b0.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['b1c1d11f8684bf886277535a1f884f02d988139aa3b231f6c26f95bb19dac98c  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '025575dd5560bae85da5e6abd8f01da7c0e5123228fad71caffa30aee69cb056  bodies.bin', 'f72fd97bafd2e94a722d61b4a61f66567b3d900842b4cb5de557331002bc3b23  comparison.json', 'd11c90cfc5ad69fb5ae4eb9412f69938b5a69d188888a4c55c5c4059183b6b7b  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def check(folder):
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == probe["SHA"]
    frames = {r["start"]: r for r in lib["eh_frame_records"](image)[1]}
    rows = (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").read_text().splitlines()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def body(a):
        return image[a-4096:frames[a]["end"]-4096]

    def call(start, site, dest):
        assert (site, 5, "call", hex(dest)) in md.disasm_lite(body(start), start)
        return image[site-4096:site-4091].hex()

    def measure(sub):
        syms = probe["symbols"](folder/sub)
        records, controls = [], {}

        def select(*args):
            return common["select"](syms, "RetraceLimit", *args)

        def support(a, pair):
            code, refs = common["extract"](pair)
            assert len(code) == len(body(a))
            stats = bp.compare(code, body(a), refs)
            assert stats["relocation_qualified"]
            print(hex(a), len(code), stats["equal_non_relocation_bytes"], "/", stats["non_relocation_bytes"])
            controls[a] = dict(symbol=pair[1].name, source_sha256=sha(code), target_sha256=sha(body(a)),
                               relocations=refs, comparison=stats)
            return refs

        for a, tag in [(0x2d12dd0, "11visit_bytes"), (0x2d12ea0, "9visit_str")]:
            support(a, select(tag, "rmp_serde"))
        for site, entry in [(0x195be71, 0x2d12dd0), (0x195befb, 0x2d12dd0), (0x195bf26, 0x2d12ea0)]:
            call(0x195ba50, site, entry)
        for i, (a, parent, site, px) in enumerate(CASES):
            ledger, = [s.split("\t") for s in rows if s.startswith(hex(a)+"\t")]
            assert not ledger[-1] and int(ledger[1], 16) == frames[a]["end"]
            market = ("PerpMarket", "SpotMarket")[i]
            pair = select("10visit_enum", "13VariantAccess", market)
            source, fields = common["extract"](pair)
            assert len(source) == len(body(a)) == 230
            caller = select(market, "deserialize_enum", "rmp_serde")
            links = support(parent, caller)
            assert any(r["offset"] == site+1-parent and r["symbol"] == pair[1].name for r in links)
            for r, dest, role in zip(fields, [0x195ba50, 0x5f4208, px, 0x60e186, 0x17c0c10],
                                     ["any_inner", b"Px", "2Px", b"Decibps", "7Decibps"], strict=True):
                off = r["offset"]
                assert r["addend"] == -4 and source[off:off+4] == bytes(4)
                label = r["symbol"]
                if isinstance(role, bytes):
                    elf, sym = syms[label]
                    k = sym["st_value"]
                    lit = elf.get_section(sym["st_shndx"]).data()[k:k+sym["st_size"]]
                    assert r["type"] == 2 and source[off-3:off] == b"\x48\x8d\x15"
                    assert lit == role == image[dest:dest+len(role)]
                    r["literal"] = role.decode()
                else:
                    assert r["type"] == 4 and role in label
                    call(a, a+off-1, dest)
                    support(dest, syms[label])
                r["expected"] = dest
            good = lib["qualified"]
            assert good(a, source, body(a), fields)
            for other in (body(a)[:-1], body(a)+b"\0", body(CASES[1-i][0])):
                assert not good(a, source, other, fields)
            for k in range(len(source)):
                bad = bytearray(body(a))
                bad[k] ^= 1
                assert not good(a, source, bad, fields)
            records.append(dict(start=a, end=frames[a]["end"], symbol=pair[1].name, fde=frames[a],
                                parent=parent, site=site, call=call(parent, site, a), source_offset=0,
                                source_body_sha256=sha(source), target_body_sha256=sha(body(a)),
                                target_hex=body(a).hex(), relocations=fields,
                                cfi=common["cfi"](pair, image, frames[a]), comparison=bp.compare(source, body(a), fields)))
            assert records[0]["source_body_sha256"] == sha(source)
        return dict(target_sha256=probe["SHA"], records=records, support=controls), source

    print("Linux x86-64 #115", probe["SHA"])
    result = measure("first")
    assert result == measure("repeat")
    for r in result[0]["records"]:
        print(hex(r["start"]), r["comparison"]["raw_equal_bytes"], "raw,",
              r["comparison"]["equal_non_relocation_bytes"], "fixed")
    print("Two builds agree. Rejected changed lengths, sibling displacements and 460 mutations.")
    return result


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__ and sys.argv[2:] in ([], ["--register"], ["--write"])
    doc, blob = check(Path(sys.argv[1]))
    files = {HERE/"comparison.json": (json.dumps(doc, indent=2)+"\n").encode(), HERE/"bodies.bin": blob}
    for path, data in files.items():
        if sys.argv[2:]:
            path.write_bytes(data)
        assert path.read_bytes() == data
        print(sha(data), path.name)
    if sys.argv[2:] == ["--register"]:
        assert HERE.parent == ITEMS
        existing = bp.load_registry(Path.cwd())["windows"]
        ev = str(HERE/"comparison.json")
        delta = []
        for i, r in enumerate(doc["records"]):
            a = r["start"]
            key = f"node115-residual-retrace-readers-{a:x}"
            for w in existing:
                if w["target"] == "node115" and a < w["end"] and w["start"] < r["end"]:
                    assert w["id"] == key
            delta.append(dict(id=key, component="orderbook", target="node115", start=a, end=r["end"],
                              label=f"RetraceLimit MessagePack Pct or Px under 404-byte reader ({a:#x})",
                              target_body_sha256=r["target_body_sha256"],
                              source=dict(path=str(HERE/"bodies.bin"), encoding="binary", offset=0,
                                          length=230, body_sha256=sha(blob)),
                              source_kind="Rust 1.95.0 ThinLTO derived RetraceLimit visitor",
                              boundary_basis="Full FDE and STT_FUNC with matching CFI and caller linkage",
                              evidence=ev, relocations=dict(path=ev, pointer=["records", i, "relocations"])))
        lib["upsert_windows"](delta, shard="research/byte-windows/fp-orderbook.json",
                              evidence={str(f): sha(b) for f, b in files.items()})
