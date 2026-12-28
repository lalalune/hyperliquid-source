"""RE-001 #3929, check the drop reached by SmallMap::deserialize at 0x2d5b830."""
import csv
import json
from pathlib import Path
import struct
import sys

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
sys.path.insert(0, str(ITEMS/"RE-009-node115-abci-config-readers"))
import harness as h
import byte_progress as bp
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

VA = 0x2de5620
NAME = "core::ptr::drop_in_place<Result<SmallMap<[u8;20],[u8;21]>,serde_json::Error>>"
DEST = [0x64df4a0, 0x2479680, 0x2df7230, 0x64df4a0, 0x64df4a0, 0x63f0a50]


# Same instruction normalization as RE-001-node115-foundation-smallmap-result-drops/build.py (MIT).
EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · 41-byte SmallMap row cleanup', '', 'Static Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'One rust-core placement in foundation. No first-party body credit.', '', '## Observations', '', 'The residual S3 ledger has empty attribution for [0x2de5620,0x2de56cd).', 'The complete 173-byte FDE has LSDA at 0x284254. The wave4 SmallMap JSON', 'reader at 0x2d5b830 compares again against its stored object. Its four', 'drop Result fields are direct calls at 0x2d5beb8, 0x2d5bec7, 0x2d5bed6', 'and 0x2d5bee5 to this FDE. Offset +96 begins the two scaled adds for a', '41-byte stride. The earlier result-drop grid tested strides divisible', 'by eight and missed this case.', '', 'Two independent locked builds of the RE-002 map and vendored serde_json', '1.0.154 with the existing drop harness give 150/173 raw equality and', '149/149 outside six four-byte object RELA fields. The two build directories', 'must be fresh. The symbol, unlinked bytes, target bytes, field types and', 'destinations, CIE, CFA, LSDA and negative model are in comparison.json.', 'Unwind comparison uses the repository personality normalization.', 'The sdallocx GOT slot 0x64df4a0 (three uses), io::Error drop 0x2df7230', 'and resume PLT 0x63f0a50 also occur in the canonical 0x2de44b0 glue.', 'The BTreeMap drop goes to 0x2479680, already separately registered.', 'The compiled 845-byte helper shares its instruction multiset with that', "target using the prior packet's branch and RIP normalization. It has", '807 raw equal bytes and fails relocation qualification in this build.', 'Instruction order and control flow are outside that multiset test.', '', '## Interpretation and limits', '', 'These calls and the Result discriminants support compiler drop glue of', 'Result<SmallMap<K,V>, serde_json::Error>. The 20+21 and 21+20 byte', 'array layouts generate identical parent bytes. Neither proves concrete', 'types or ordering. Only one extent is counted. A 20+22 control gives', '169 bytes and fails the tree multiset check. Flipping the low bit', 'at each byte position fails comparison or the destination checks.', 'A shortened FDE fails independently. The linked destinations are', 'observations, not predicted relocations. No helper, data, allocator,', 'whole-image, twin or gate credit is taken.', '', '## Replay from repository root', '', 'Rust 1.95.0 (59807616e, LLVM 22.1.2), Capstone 5.0.7. build.sh', 'specializes the existing MIT harness with three plain layouts and a', 'nested layout probe. It builds objects only with the locked dependency', 'graph, ThinLTO, 16 codegen units, overflow checks and by-reference', 'io::Error drop. The nested probe produced a 198-byte drop, short of', 'the 302 bytes at 0x2df3bf0. That placement is excluded.', '', '```sh', 'd=research/work-items/RE-001-node115-smallmap-drop41', 'bash "$d/build.sh" work/drop41-a', 'bash "$d/build.sh" work/drop41-b', 'python3 "$d/check.py" work/drop41-a work/drop41-b | diff -u "$d/offline.log" -', '(cd "$d" && sha256sum -c MANIFEST.sha256)', '```', '', "For registration append `--register` to check.py's arguments and run", '`make catalogue`. No node code runs.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['8280fe1a7efcf374826d8926da0361a6522700ce0f30e5f3b67c872cf2ba9419  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '373459b4bc318011aded6e0bb8faed7f1aebe1ae19ab45c7cd3bb9beef79b655  build.sh', '640ba42798edccb91cee7425c16045910a6129f20d8b64ef1351d0d992253baf  comparison.json', '6e8d4f21471801558e3c08500b8cd56507e027f88330049c42e570cec18d85f6  bodies.bin', '6cabb0a26f9351eb68dc58a037016a765ec3b94e2d13dc2ffd6dae9840d934c8  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def multiset(code):
    """Instructions of a body as a multiset; rip-relative operands and branch targets masked, all immediates and
    displacements (node layout constants) kept. Equal multisets tolerate instruction scheduling order only."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    return sorted((i.mnemonic, 'RIP' if 'rip' in i.op_str else 'REL' if i.mnemonic.startswith('j') or i.mnemonic == 'call' else i.op_str)
                  for i in md.disasm(code, 0))


def resolve(code, va, field):
    pos = field["offset"]
    assert field["addend"] == -4
    return va + pos + 4 + struct.unpack_from("<i", code, pos)[0]


def extract(directory, image):
    root = Path(directory)
    funcs = {}
    for p in sorted((root/"target/release/deps").glob("smallmap_drops-*.smallmap_drops.*.rcgu.o")):
        if p.read_bytes()[:4] != b"\x7fELF":
            continue
        for f in h.functions([p], ""):
            assert f.name not in funcs
            funcs[f.name] = f, p
    raw = image.body(VA, 173)
    target = image.frame(VA)
    assert target["range"] == 173
    models = []
    for ty in ("Ahj14_Ahj15_", "Ahj15_Ahj14_", "Ahj14_Ahj16_"):
        (f, p), = [(f, p) for f, p in funcs.values() if "8SmallMap"+ty in f.name
                   and "6result6Result" in f.name and "serde_json5error5Error" in f.name]
        obj = unwind.Object(p.read_bytes())
        refs = [dict(r, symbol=x["symbol"]) for r, x in zip(f.relocations, f.fields, strict=True)]
        assert [x["kind"] for x in refs] == [9,4,4,9,9,4]
        names, = [names for names, section, _, _ in obj.functions() if section == f.fields[2]["section"]]
        refs[2]["symbol"], = names
        assert "3std2io5error5Error" in refs[2]["symbol"]
        assert all(refs[i]["symbol"] == "sdallocx" for i in (0,3,4))
        assert refs[5]["symbol"] == "_Unwind_Resume"
        assert "8BTreeMap"+ty in refs[1]["symbol"]
        helper, _ = funcs[refs[1]["symbol"]]
        tree = image.body(DEST[1], image.frame(DEST[1])["range"])
        assert len(helper.body) == len(tree) == 845
        hc = bp.compare(helper.body, tree, helper.relocations)
        same = multiset(helper.body) == multiset(tree)
        models.append(dict(symbol=f.name, length=len(f.body), tree=helper.name, tree_sha256=bp.digest(helper.body),
                           tree_raw=hc["raw_equal_bytes"], tree_qualified=hc["relocation_qualified"],
                           tree_instruction_multiset=same))
        if ty == "Ahj14_Ahj16_":
            assert len(f.body) == 169 and not same
            continue
        assert same
        for field, addr in zip(refs, DEST, strict=True):
            assert resolve(raw, VA, field) == addr
            field["destination"] = addr
        frame = obj.frame(f.index, 0)
        assert unwind.cause(frame, target) == "equal"
        assert unwind.cause(dict(frame, range=172), target) == "range"
        if ty == "Ahj15_Ahj14_":
            assert f.body == body and f.relocations == primary.relocations
            continue
        primary, body, fields = f, f.body, refs
    def accepts(code):
        return (bp.compare(body, code, primary.relocations)["relocation_qualified"]
                and [resolve(code, VA, r) for r in fields] == DEST)
    assert accepts(raw)
    for i in range(173):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert not accepts(bad)
    record = dict(start=VA, end=VA+173, source_offset=0, source_body_sha256=bp.digest(body),
                  target_body_sha256=bp.digest(raw), target_hex=raw.hex(), relocations=fields,
                  comparison=bp.compare(body, raw, primary.relocations), models=models, unwind="equal",
                  fde=target["fde"], cfa=target["cfa"].hex(), cie=target["cie"].hex(), lsda=target["lsda"].hex())
    return body, record, bp.digest((root/"src/main.rs").read_bytes())


def inspect():
    data = h.NODE.read_bytes()
    assert bp.digest(data) == h.SHA256
    image = unwind.Image(data, unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as src:
        row, = [r for r in csv.reader(src, delimiter="\t") if r[0] == hex(VA)]
        assert row[1:4] == [hex(VA+173), "173", "0x284254"] and not row[-1]
    caller = 0x2d5b830
    code = image.body(caller, image.frame(caller)["range"])
    model = json.loads((ITEMS/"RE-001-node115-foundation-small-map-json-wave4/records.json").read_text())["models"][14]
    assert bp.compare(bytes.fromhex(model["body"]), code, model["fields"])["relocation_qualified"]
    calls = [f for f in model["fields"] if f.get("role") == "drop Result<SmallMap>"]
    assert [caller+r["offset"]-1 for r in calls] == list(range(0x2d5beb8,0x2d5bee6,15))
    assert all(code[r["offset"]-1] == 0xe8 and resolve(code, caller, r) == VA for r in calls)
    canon = image.body(0x2de44b0, image.frame(0x2de44b0)["range"])
    assert [resolve(canon, 0x2de44b0, dict(offset=i,addend=-4)) for i in (65,115,138,157,165)] == DEST[:1]+DEST[2:]
    assert Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
    body, record, sha = extract(sys.argv[1], image)
    assert (body, record, sha) == extract(sys.argv[2], image)
    return body, dict(target_sha256=h.SHA256, records=[record], rust_sha256=sha, caller=caller, calls=calls)
def register(doc, body, report):
    assert P.parent == ITEMS
    key = "node115-smallmap-drop41-2de5620"
    src, ev = str(P/"bodies.bin"), str(P/"comparison.json")
    r, = doc["records"]
    for w in load()["windows"]:
        if w["target"] == "node115" and w["start"] < VA+173 and w["end"] > VA:
            assert w["id"] == key
    window = dict(id=key, component="foundation", dependency="rust-core", target="node115",
                  start=VA, end=VA+173, evidence=ev, label=NAME+" (layout representatives)",
                  boundary_basis="Complete FDE, four caller sites, STT_FUNC and unwind comparison",
                  source_kind="Rust 1.95.0 ThinLTO Result drop",
                  source=dict(path=src, offset=0, length=173, encoding="binary", body_sha256=bp.digest(body)),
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
    assert __debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])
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
    print("Both builds agree. Byte mutations, 42-byte layout and shortened frame rejected.")
    if "--register" in sys.argv:
        register(doc, body, report)
