"""RE-001 #3929. Unsigned pair sequence element MessagePack FDE in the unassigned S3 residual."""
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
ROOT, RES, GROW = 0x531cfc0, 0x5963a10, 0x5963650
LOC, GOT, PANIC = 0x64a46c8, 0x64df520, 0x1681da0
CALL = {RES: "do_reserve_and_handle", GROW: "finish_grow",
        0x57ceba0: "write_array_len", 0x57cee80: "write_array_len",
        0x57d00b0: "write_uint", 0x57cfd20: "write_uint",
        0x5324f50: "SerializeTuple$GT$3end", 0x5325140: "SerializeTuple$GT$3end"}
DESTS = {ROOT: [0x57ceba0, 0x57cee80, 0x57d00b0, 0x57d00b0, 0x5324f50,
                0x57cfd20, 0x57cfd20, 0x5325140, GROW, RES, RES, LOC, GOT]}
SITES = [0x52f2171, 0x52f22cd, 0x52f23e6, 0x52f248e, 0x52f25f4, 0x52f2732]
PATHS = {ROOT: [(0x52f1fc0, site, ROOT) for site in SITES]}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · MessagePack pair sequence element at 0x531cfc0', '', 'Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Source base 9ec5f3d02e. Static analysis only. S3 residual row 103764', 'has no neighbour attribution. Is the writer a generic sequence element', 'with direct and buffered output? Allocation foundation, dependency', 'vendored-crates. No gate change.', '', '## Observations', '', 'ELF .text FDE at 0xf699d4 covers [0x531cfc0, 0x531d2a3), 739 bytes.', 'In the FDE [0x52f1fc0, 0x52f2808), calls at 0x52f2171, 0x52f22cd,', '0x52f23e6, 0x52f248e, 0x52f25f4 and 0x52f2732 each load adjacent', 'words into rdx and rcx from offsets 0 and 8. [check.py](check.py)', 'decodes these instructions from the caller start.', '', 'The input test at 0x531cfe7 distinguishes the minimum signed 64-bit', 'word. This path follows +0x28 and tests byte +0xc of the referenced', 'serializer. The other uses the embedded serializer and byte +0x1c.', 'The corresponding inline headers at 0x531d074 and 0x531d103 write', '0x92. When the respective byte is 2 the code calls the corresponding', 'array length helper with 2 instead. Each path writes the two inputs', 'through a single unsigned encoder and finishes the tuple.', '', '| Path | Header | Two unsigned values | Tuple end |', '| --- | --- | --- | --- |', '| Direct | 0x57ceba0 | 0x57d00b0 | 0x5324f50 |', '| Buffered | 0x57cee80 | 0x57cfd20 | 0x5325140 |', '', 'After a successful buffered end, the dword at +0x20 is checked against', '0xffffffff at 0x531d17a before increment. The overflow edge at 0x531d296', 'references Location 0x64a46c8. Its relative relocation points to a', '61-byte path at 0x43ec7e ending in rmp-serde/src/encode.rs. Line 525', 'column 17 is the checked increment of buf.elem_count in the vendored', '1.3.0 source. The corresponding object relocation identifies src/encode.rs', 'with the same line and column. The path prefixes and lengths differ.', 'The GOT entry 0x64df520 resolves to 0x1681da0, which references the', 'addition overflow message at 0x46eadd.', '', '## Inference and comparison', '', '[seq.rs](seq.rs) instantiates the rmp-serde 1.3.0 SerializeSeq method', 'on MaybeUnknownLengthCompound with a (u64, u64) item. Copied slice', 'and deque iterators expose its two-word calling convention. This', 'establishes a matching generic implementation. The original collection,', 'integer newtypes and business meanings remain unknown. No caller credit.', '', '[build.sh](build.sh) uses the locked RE-006 TWAP harness for dependencies.', 'In scratch copies only, it exposes FallibleWriter and sets inline hints', 'for the marker, tuple creation and element. It gives the same rmp 0.8.14', 'array length implementation separate inline hints for the initial tuple', 'and its fallback. A for loop in collect_seq preserves element order and', 'first-error propagation for these iterators. With try_for_each, four', 'codegen units gave 722 bytes and passed the pair by pointer. With the', 'loop, four units gave 739 but differed at offsets 574, 577 and 578', '(comparison of the finish_grow result). Two units give the match.', 'These are probe settings. No original build flags are inferred.', '', '[records.json](records.json) retains the raw differences, operand bindings,', 'hashes, edges and CFI rows. Two builds agree on [objects.bin](objects.bin).', '700/739 bytes match raw and all 687 outside the 11 PLT32, one PC32 and', 'one GOTPCREL operand match. Each field is four bytes wide with addend', '−4. The checker resolves each target operand, verifies helper roles and', 'distinct bindings, and compares all 16 decoded relative-PC CFI rows.', 'Neither side has an LSDA. Every one-bit mutation at each code byte and', 'a one-byte truncation fail, 740 controls. [offline.log](offline.log)', 'shows the four matching helper shapes outside their own operands and', 'four unequal helper extents. No helper, separate data or vtable credit.', 'No vtable dispatch was observed. Linked relocation identity, transitive', 'callees, physical unwind encoding and whole-ELF identity remain open.', 'Next compare the adjacent larger element at 0x531d660 after checking', 'current ownership and registrations.', '', '## Reproduce', '', 'Linux AMD64, rustc 1.95.0 (59807616e), ThinLTO, opt-level 3, checked', 'overflow, two codegen units. Python 3.12.3, pyelftools 0.33, Capstone', '5.0.7 and GNU readelf 2.42. The checker adapts the backstop and', 'runtime-config packet comparisons. Capture used --record, then', '--register and make catalogue. Replay ignores symbol disambiguators.', 'No execution of the captured node or probes.', '', '```sh', 'set -e', 'p=research/work-items/RE-001-node115-uint-pair-element', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for d in work/element-a work/element-b; do', '    python3 -B "$p/check.py" --check "$d" >"$d.log"', '    diff -u "$p/offline.log" "$d.log"', 'done', 'python3 tools/byte_window_overlaps.py', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['72e83ea679a5130a3e1fe2c320a461e88871b7d0081563709276b353fcf9b169  README.md', 'ab6754bd84adabf7cbfdafaaf58ee15ecd7144b8dbeceacf2a580482590a2319  seq.rs', '44367075d03ba9d736a752e0691b4b54c37c6a5a0a6f5158cb3730f16eaad661  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '91e74d2142e1a8a6e3cd1de0d15efcae5bffabdf83feb973b67ee17ceba8be61  objects.bin', '58949983811dcc861d1c1db2e12f14cc0ae0aab36572d856eca7959eaf51c471  records.json', '205a4403be9297f768847e74ef28e89a17650660e3f3a5fa6f92d43ac572ec9f  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def location(obj, ref, read, links):
    # Separate the compiler's filename relocation from the code's PC32.
    data = obj.get_section(ref["st_shndx"])
    rel = obj.get_section_by_name(".rela"+data.name)
    r, = rel.iter_relocations()
    assert (r["r_info_type"], r["r_offset"], r["r_addend"]) == (1, 0, 0)
    sym = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
    filename = obj.get_section(sym["st_shndx"]).data()
    assert ref["st_value"] == sym["st_value"] == 0
    _, size, line, col = struct.unpack("<QQII", data.data())
    assert filename[:size].endswith(b"/src/encode.rs")
    _, length, row, column = struct.unpack("<QQII", read(LOC, 24))
    assert links[LOC] == 0x43ec7e
    assert length == 61 and read(links[LOC], length).endswith(b"/rmp-serde/src/encode.rs")
    assert (line, col) == (row, column) == (525, 17)
    return dict(file_va=links[LOC], file_length=length, line=row, column=column)


def run(out):
    image = prior.NODE.read_bytes()
    assert sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("Linux AMD64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}

    links = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    with (Path("research/work-items") / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(f, delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    defs = {}
    for path in (out / "element").glob("seq.seq.*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_size"] and sym.name:
                defs[sym.name] = (path, obj, sym)
    targets = dict(frames(prior.NODE, {(a, fdes[a]["end"]) for a in PATHS}))
    rows, blob, helpers, rejected = [], b"", {}, 0
    bound = {}
    for a, dests in DESTS.items():
        fde = fdes[a]
        n = fde["end"]-a
        assert fde["section"] == ".text" and not fde["lsda"]
        assert ledger[a] == fde["end"] == 0x531d2a3
        def insns_at(base):
            return {i.address: i for i in prior.insns(read(base, fdes[base]["end"]-base), base)}
        parent = list(insns_at(0x52f1fc0).values())
        assert [i.address for i in parent if i.mnemonic == "call" and i.op_str == hex(ROOT)] == SITES
        for site, base in zip(SITES, ("rbx", "r15", "rbx", "rbp", "rbx", "rbp"), strict=True):
            index = next(j for j, ins in enumerate(parent) if ins.address == site)
            first, second = parent[index-4:index-2]
            assert first.mnemonic == second.mnemonic == "mov"
            assert first.op_str == f"rdx, qword ptr [{base}]"
            assert second.op_str == f"rcx, qword ptr [{base} + 8]"
        body = insns_at(a)
        assert body[0x531d074].op_str.endswith(", 0x92")
        assert body[0x531d103].op_str.endswith(", 0x92")
        assert body[0x531d17a].mnemonic == "cmp" and body[0x531d17a].bytes.hex() == "83f8ff"
        assert body[0x531d17d].op_str == "0x531d296"
        assert prior.target(body[0x531d296]) == LOC and prior.target(body[0x531d29d]) == GOT
        assert links[GOT] == PANIC and prior.target(insns_at(PANIC)[0x1681da7]) == 0x46eadd
        assert read(0x46eadd, 28) == b"attempt to add with overflow"
        tag = "rmp-serde MaybeUnknownLengthCompound::serialize_element"
        name, = [s for s in defs if "rmp_serde..encode..MaybeUnknownLengthCompound" in s
                 and "SerializeSeq$GT$17serialize_element" in s and defs[s][2]["st_size"] == n]
        path, obj, sym = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        assert sym["st_value"] == 0 and len(raw) == sym["st_size"] == n, (name, len(raw), n)
        assert obj.get_section_by_name(".gcc_except_table."+name) is None
        rel = obj.get_section_by_name(".rela"+sec.name)
        fields = []
        for r, dest in zip(rel.iter_relocations(), dests, strict=True):
            ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
            k, off = r["r_info_type"], r["r_offset"]
            assert r["r_addend"] == -4 and raw[off:off+4] == bytes(4)
            field = dict(offset=off, width=4, kind=k, addend=-4, destination=dest, symbol=ref.name)
            if not ref.name:
                field["symbol"] = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.").removeprefix("unlikely.")
            if dest == LOC:
                assert k == 2 and field["symbol"].startswith(".data.rel.ro.")
                field["location"] = location(obj, ref, read, links)
            elif dest == GOT:
                assert k == 9 and "panic_const_add_overflow" in ref.name
                field["resolved"] = PANIC
            else:
                assert k == 4 and CALL[dest] in field["symbol"] and dest in fdes
                assert bound.setdefault(dest, field["symbol"]) == field["symbol"]
            fields.append(field)
        native = read(a, n)
        metrics = check(a, raw, fields, b"", native, b"")
        print(hex(a), n, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"], "fixed")
        item = dict(start=a, end=a+n, fde=fde["fde"],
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
                rejected += 1
            else:
                raise AssertionError("accepted corruption")
        item.update(tag=tag, source_offset=len(blob), edges=PATHS[a], cfi=cfi)
        rows.append(item)
        blob += raw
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
        helpers[hex(dest)] = h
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
        w = dict(id=f"node115-uint-pair-element-{a:x}", component="foundation", dependency="vendored-crates", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} MessagePack (u64,u64) ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO rmp-serde 1.3.0 probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, six pair loads, checked-add Location and decoded CFI, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        assert hits == [w] or (mode == "--register" and not hits)
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-01.json", evidence=pins)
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
