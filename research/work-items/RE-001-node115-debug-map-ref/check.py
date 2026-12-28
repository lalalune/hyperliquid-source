"""RE-001 #3929. Reference Debug for a 40-byte hybrid map entry."""
import csv
import io
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
BASE = ITEMS/"RE-001-node115-residual-map-debug"
probe = runpy.run_path(str(BASE/"check.py"))
from vaults_registry_i3925 import load, upsert_windows
import unwind_compare_115 as unwind
import byte_progress as bp

VA = 0x3c4c600
DEST = [0x46eadb, 0x6482160, 0x6482180, 0x64e1ec0, 0x37cb5f0,
        0x46e84c, 0x46e84f, 0x6407830, 0x64df6b8]
NAME = "<&M<Key16, Value24> as core::fmt::Debug>::fmt"


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Reference Debug for a map with 40-byte entries', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference 1dbda9dbdd. Foundation allocation, dependency rust-core.', 'Static only. No gate requested.', '', '## Evidence', '', 'The empty-attribution s3 FDE at ELF VA 0x3c4c600..0x3c4c807 is', 'addressed by the LEA at 0x41ca197 in 0x41ca180. The formatter', 'loads a pointer from the first argument. It opens a debug map,', 'selects the ring or tree representation, advances the ring by', '0x28 at 0x3c4c751 and addresses the second field at +0x10.', 'At 0x3c4c775 it calls BTreeMap iterator next 0x37cb5f0. The key', 'and value vtables at 0x6482160 and 0x6482180 each hold size and', 'alignment 8 for a reference. The +24 relocations name 0x38db300', 'and 0x3d817b0. DebugMap::entry uses 0x64e1ec0 resolving to', '0x167e3c0. The checker compares both brace literals, panic text', 'and the core fmt/builders.rs source location. See comparison.json', 'for raw target bytes, table destinations and compiled symbols.', '', '## Implementation and comparison', '', 'The MIT RE-001-node115-residual-map-debug formatter is instantiated', 'in scratch with [u64;2] and [u64;3] wrappers. Those are layout', 'representatives. The compiled outer symbol is the blanket Debug', 'implementation for a reference. The two storage variants and loop', "are consistent with L1Map. The wrapper's risk allocation alone cannot", 'identify either payload. No first-party credit.', '', 'Two fresh rustc 1.95.0 ThinLTO builds match in bytes, references', 'and CFI. One complete 519-byte STT_FUNC matches 483 bytes raw,', '483/483 outside nine four-byte RELA operands with addend -4.', 'Each target displacement resolves to its recorded destination.', 'CIE and CFA agree and no LSDA is present. Swapping vtable addresses,', 'shortening the frame or flipping the low bit at any byte fails.', 'Vtable method behavior, actual type names, independent link addresses,', 'global data, other users and full identity remain open. Next identify', 'the payloads via the two dynamic formatting methods.', '', '## Reproduce', '', 'From repository root on Linux x86-64 with Python 3.12.3, pyelftools,', "GNU c++filt and Rust 1.95.0. The checker uses the prior packet's flags", '(-O3, overflow checks, 16 CGUs, ThinLTO import limit 40, saved objects,', 'v0 symbols). The linked probe is inspected statically.', '', '    set -eo pipefail', '    p=research/work-items/RE-001-node115-debug-map-ref', '    (cd "$p" && sha256sum -c MANIFEST.sha256)', '    python3 "$p/check.py" | diff -u "$p/offline.log" -', '    make verify catalogue-check', '', 'For initial registration append --register to the checker command', 'and run make catalogue. Registration uses vaults_registry_i3925', 'with the dep-rust-core-02 shard.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['1aa1ca7105a90f2a755674e3cfb29997df468fbcf7c2fbd63b8068b64aeacf72  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '67a2c6806791623e675ed95d650bd6c3ef70aa20d31c45491eed236763709d5a  comparison.json', '42124120c515b7dd27cdb5a9dbccb5cd5a915c7b50813ccc18c6370021ff9608  bodies.bin', 'f5d8136ae34502278b6abf2bf3543f9dcf68363424ea141267e3da178f3f3c56  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def compile_case(out):
    out.mkdir()
    src = (BASE/"mapfmt.rs").read_text()
    src = src.replace("type Rounds =", "layout!(Key16: [u64;2], Value24: [u64;3]);\ntype Rounds =")
    src = src.replace("retain!(Ip,", "retain!(Key16, Value24, &M<Key16, Value24>),\n        retain!(Ip,")
    (out/"mapfmt.rs").write_text(src)
    build = probe["build"]
    build.__globals__.update(P=out, CASES=probe["CASES"]+[NAME])
    sym, body, refs = build(out)[NAME]
    frames = []
    for path in out.glob("mapfmt.mapfmt*.rcgu.o"):
        obj = unwind.Object(path.read_bytes())
        for names, section, offset, size in obj.functions():
            if sym in names:
                frames.append(obj.frame(section, offset))
    frame, = frames
    return sym, body, refs, frame, bp.digest(src.encode())


def inspect():
    data = Path("artifacts/node/115/hl-node").read_bytes()
    assert bp.digest(data) == probe["SHA"]
    elf = ELFFile(io.BytesIO(data))
    rel = probe["relatives"](elf)
    read = probe["read"]
    image = unwind.Image(data, unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as src:
        row, = [r for r in csv.reader(src, delimiter="\t") if r[0] == hex(VA)]
        assert row[1:4] == [hex(VA+519), "519", ""] and not row[-1]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        result = compile_case(Path(tmp)/"a")
        assert result == compile_case(Path(tmp)/"b")
    sym, body, refs, frame, source_hash = result
    target = image.frame(VA)
    assert target["range"] == 519 and target["lsda"] is None
    status = unwind.cause(frame, target)
    assert status in ("equal", "padding")
    assert unwind.cause(dict(frame, range=518), target) == "range"
    xref = read(elf, 0x41ca197, 7)
    assert xref[:3] == b"\x48\x8d\x05" and struct.unpack_from("<i", xref, 3)[0]+0x41ca19e == VA
    assert image.frame(0x41ca180)["range"] > 30
    raw = read(elf, VA, 519)
    assert [r["type"] for r in refs] == [2,2,2,9,4,2,2,2,9]
    matches = probe["matches"]
    assert matches(VA, body, raw, refs, DEST)
    assert not matches(VA, body, raw, refs, [DEST[0], DEST[2], DEST[1], *DEST[3:]])
    assert "Iter<Key16, Value24>" in refs[4]["demangled"]
    assert "DebugMap>::entry" in refs[3]["demangled"]
    assert image.frame(DEST[4])["range"] > 0
    assert rel[DEST[3]] == 0x167e3c0 and rel[DEST[8]] == 0x1680e80
    for i, ty, method in [(1, "Key16", 0x38db300), (2, "Value24", 0x3d817b0)]:
        assert refs[i]["method"] == f"<&{ty} as core::fmt::Debug>::fmt"
        assert struct.unpack("<QQQ", read(elf, DEST[i], 24)) == (0, 8, 8)
        assert rel[DEST[i]+24] == method and image.frame(method)["range"] > 0
        refs[i]["node_method"] = method
    for i in (0,5,6):
        literal = refs[i]["literal"].encode()
        assert read(elf, DEST[i], len(literal)) == literal
    assert refs[7]["location"] == probe["location"](elf, rel, DEST[7])
    for i in range(519):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert not matches(VA, body, bad, refs, DEST)
    for entry, dest in zip(refs, DEST, strict=True):
        entry["destination"] = dest
    record = dict(start=VA, end=VA+519, symbol=sym, source_offset=0, source_body_sha256=bp.digest(body),
                  target_body_sha256=bp.digest(raw), target_hex=raw.hex(), xref=xref.hex(), xref_va=0x41ca197,
                  relocations=refs, comparison=bp.compare(body, raw, refs), unwind=status, fde=target["fde"],
                  cfa=target["cfa"].hex(), object_cfa=frame["cfa"].hex(), cie=target["cie"].hex())
    return body, dict(target_sha256=probe["SHA"], records=[record], flags=probe["FLAGS"], rust_sha256=source_hash)


def register(doc, body, report):
    assert P.parent == ITEMS
    key = "node115-debug-map-ref-3c4c600"
    src, ev = str(P/"bodies.bin"), str(P/"comparison.json")
    r, = doc["records"]
    for w in load()["windows"]:
        if w["target"] == "node115" and w["start"] < VA+519 and w["end"] > VA:
            assert w["id"] == key
    window = dict(id=key, component="foundation", dependency="rust-core", target="node115",
                  start=VA, end=VA+519, evidence=ev, label=NAME+" (layout representatives)",
                  boundary_basis="Complete FDE, address load, STT_FUNC and unwind comparison",
                  source_kind="Rust 1.95.0 ThinLTO reference Debug",
                  source=dict(path=src, offset=0, length=519, encoding="binary", body_sha256=bp.digest(body)),
                  target_body_sha256=r["target_body_sha256"],
                  relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    upsert_windows([window], shard="research/byte-windows/dep-rust-core-02.json",
                   evidence={src: bp.digest(body), ev: bp.digest(report)})


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__ and sys.argv[1:] in ([], ["--write"], ["--register"])
    body, doc = inspect()
    report = (json.dumps(doc, indent=1)+"\n").encode()
    for name, content in [("bodies.bin", body), ("comparison.json", report)]:
        if "--write" in sys.argv:
            (P/name).write_bytes(content)
        assert (P/name).read_bytes() == content
        print(name, bp.digest(content))
    print("Linux x86-64 #115", doc["target_sha256"])
    r = doc["records"][0]
    print(hex(VA), r["comparison"]["raw_equal_bytes"], "raw,", r["comparison"]["equal_non_relocation_bytes"],
          "stable, unwind", r["unwind"])
    print("Both builds agree. Byte mutations, swapped tables and shortened frame rejected.")
    if "--register" in sys.argv:
        register(doc, body, report)
