"""RE-001 #3929. Dated transaction MessagePack sequence element in the unassigned S3 residual."""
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
ROOT, FREE, UNWIND = 0x531d2b0, 0x64df4a0, 0x63f0a50
LOC, ADD, CONVERT, CLEAN = 0x64a46c8, 0x64df520, 0x64e22c0, 0x64df4c0
GOT = {FREE: ("_rjem_sdallocx", 0x635de30), ADD: ("panic_const_add_overflow", 0x1681da0),
       CONVERT: ("signed", 0x176a1f0), CLEAN: ("panic_in_cleanup", 0x1680cab)}
CLONE, DROP = 0x5acd160, 0x5b1ccc0
CALL = {0x530ffc0: "$RF$T$GT$9serialize", 0x53213e0: "SerializeTuple$GT$17serialize_element",
        CLONE: "clone..Clone$GT$5clone", DROP: "drop..Drop$GT$4drop",
        0x57ceba0: "write_array_len", 0x57d00b0: "write_uint",
        0x5b63fb0: "seq..Wire$GT$9serialize", 0x5324f50: "SerializeTuple$GT$3end",
        0x5963650: "finish_grow", 0x5963a10: "do_reserve_and_handle"}
DESTS = {ROOT: [0x530ffc0, 0x53213e0, CLONE, CONVERT, DROP, 0x57ceba0, 0x57d00b0, FREE,
                CLONE, CONVERT, 0x5b63fb0, DROP, 0x5324f50, FREE, 0x5963650, 0x5963a10,
                LOC, ADD, DROP, CLEAN, FREE, UNWIND]}
PATHS = {ROOT: [(0x52e0e50, 0x52e157e, ROOT), (0x52e0e50, 0x52e18fd, ROOT),
                (ROOT, 0x531d2f5, 0x530ffc0), (ROOT, 0x531d387, 0x53213e0),
                (0x53213e0, 0x53214c6, 0x5307510)]}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Sequence element for a dated transaction at 0x531d2b0', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base 4f21bec70d. The S3 residual has no neighbour attribution.', 'Does the outer element writer belong to rmp-serde, and does it use', 'the previously compared dated pair on its buffered path?', '', '## Evidence', '', 'In ELF virtual addresses, FDE 0x13444e4 covers the 940 bytes of', '.text at [0x531d2b0, 0x531d65c). [check.py](check.py) decodes', 'the following edges from FDE starts. The 0x52e0e50 sequence calls', 'the element at 0x52e157e and 0x52e18fd. The loop advances rbp by', '0x160 at 0x52e1912. The element delegates to', '[0x530ffc0](../RE-001-node115-dated-signed-pair/) at 0x531d2f5.', 'On success the buffered count at +32 is compared to u32::MAX', 'at 0x531d30e. Overflow selects the Location at 0x64a46c8,', 'rmp-serde/src/encode.rs line 525 column 17. The target and object', 'agree on line and column. The build paths differ.', '', 'On the other output path the header store at 0x531d34a writes 0x92.', 'The tuple element at 0x53213e0 calls 0x5307510 at 0x53214c6.', 'That formatter loads 0x54 (T) at 0x5307581. At 0x531d397 the caller', 'advances r15 by 16. Two paths call 0x5acd160 and then GOT', '0x64e22c0, whose RELATIVE addend is 0x176a1f0. One path calls', '0x5b63fb0 to serialize the converted value. Both paths and the cleanup', 'call 0x5b1ccc0. These destinations and the 352-byte stride support', 'the dated signed transaction interpretation from the paired writer.', '', '## Implementation and comparison', '', 'The selected symbol is SerializeSeq::serialize_element on', 'rmp-serde 1.3.0 MaybeUnknownLengthCompound. Allocation foundation,', 'dependency vendored-crates. [element.rs](element.rs) adapts the', 'dated pair probe. Three u32 words model only the timestamp layout,', 'with the signed input at +16. The wire record models field offsets.', 'The clone, conversion and drop boundaries remain external.', 'No key, input transaction or runtime execution is involved.', '', '[build.sh](build.sh) adapts the [row probe](../RE-001-node115-row-pair-elements/).', 'It uses locked TWAP dependencies, disposable copies of rmp 0.8.14 and', 'rmp-serde, a public FallibleWriter, explicit collection loop, separate', 'tuple length instance and inline hints. The Rust 1.95.0 ThinLTO probe', 'uses six codegen units, checked arithmetic, import limit 100 and an', 'extra LLVM codegenprepare pass. Omitting that pass gives 940 bytes', 'with three fixed mismatches at offsets 755, 759 and 760 in the', 'finish_grow result comparison and branch. Four units with the pass', 'give 929 bytes. A chrono::NaiveDateTime trial with the extra pass', 'hit SIGILL inside LLVM CodeGenPrepare. The retained layout probe', 'makes no timestamp serialization claim.', '', '[objects.bin](objects.bin) and [records.json](records.json) retain', 'the compiler bytes, both body hashes, edges, masks and helper checks.', '866/940 bytes agree raw. All 852 bytes outside the 14 PLT32, seven', 'GOTPCREL and one PC32 fields agree. Each field is four bytes with', 'addend -4. Destinations come from #115. All 16 decoded CFI rows', 'and 64 LSDA bytes at 0x3a33e4 agree. [offline.log](offline.log)', 'records 1,005 rejected controls covering one bit in each code and', 'exception-table byte plus truncation.', '', 'The buffered pair, tuple end, finish_grow and reserve helper agree', 'outside their own fields. Six direct helpers differ in extent.', 'No helper credit, independent link, physical unwind encoding, data,', 'vtable or identity gate claim. Next isolate the 298-byte timestamp', 'element 0x53213e0 and check its existing registration before reuse.', '', '## Reproduce', '', 'Linux AMD64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,', 'GNU readelf 2.42. Initial capture uses --record then --register', 'and make catalogue. Replay normalizes compiler symbol suffixes.', '', '```sh', 'set -e', 'p=research/work-items/RE-001-node115-dated-seq-element', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for out in work/dated-a work/dated-b; do', '    python3 -B "$p/check.py" --check "$out" >"$out.log"', '    diff -u "$p/offline.log" "$out.log"', 'done', 'python3 tools/byte_window_overlaps.py', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['b301e7717be55e21298f335c4585cf14873716e12a19e093e3eb752401f5ed93  README.md', '8bbf39e3f301ed9d5508f6bf258d5cc5c8b56c69073caea25a7d00cb1ca7bda1  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '65a7949b88eba547dceeb8f360cf49f3b4984de13c0a951218d29ce79bafb5f8  element.rs', '5793ecc880c6d10e833240cdc2c9b32435187b81be57db0a8a15acd27006f274  objects.bin', '2ed7a1a71a6acf63b275b322333dbf6194f8a6c0d6b4141a8e8dae13df9a999b  offline.log', '7e6a120aed2a16b10302b2e93f45cbc58a058af9db491ae04fc9d6ade558d112  records.json']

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
    dyn = elf.get_section_by_name(".rela.dyn")
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", dyn.data()) if k == 8}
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
        directory = "dated-element"
        defs = {}
        for path in (out / directory).glob("seq.seq.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym.name:
                    defs[sym.name] = (path, obj, sym)
        fde = fdes[a]
        n = fde["end"]-a
        assert fde["section"] == ".text" and fde["lsda"] == 0x3a33e4
        assert ledger[a] == fde["end"] == 0x531d65c
        def insns_at(base):
            return {i.address: i for i in prior.insns(read(base, fdes[base]["end"]-base), base)}
        row = insns_at(a)
        parent = insns_at(0x52e0e50)
        assert parent[0x52e1912].mnemonic == "add" and parent[0x52e1912].op_str == "rbp, 0x160"
        assert insns_at(0x5307510)[0x5307581].op_str == "esi, 0x54"
        assert row[0x531d397].op_str == "r15, 0x10"
        assert row[0x531d5a3].bytes.hex() == "807c245000"
        count = 0x531d30e
        assert row[count].bytes.hex() == "83f8ff"
        assert row[count+3].mnemonic == "je" and prior.target(row[int(row[count+3].op_str, 16)]) == LOC
        assert sum(i.mnemonic == "mov" and i.op_str.endswith(", 0x92") for i in row.values()) == 1
        plt = elf.get_section_by_name(".rela.plt")
        names = elf.get_section(plt["sh_link"])
        slot = prior.target(prior.insns(read(UNWIND, 6), UNWIND)[0])
        assert [names.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
                if r["r_offset"] == slot] == ["_Unwind_Resume"]
        tag = "rmp-serde MaybeUnknownLengthCompound::serialize_element"
        key = "SerializeSeq$GT$17serialize_element"
        name, = [s for s in defs if key in s and defs[s][2]["st_size"] == n
                 and "rmp_serde..encode..MaybeUnknownLengthCompound" in s]
        path, obj, sym = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        assert sym["st_value"] == 0 and len(raw) == sym["st_size"] == n, (name, len(raw), n)
        table = obj.get_section_by_name(".gcc_except_table."+name).data()
        assert len(table) == 64 and not obj.get_section_by_name(".rela.gcc_except_table."+name)
        lsda = read(fde["lsda"], len(table))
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
            elif dest == LOC:
                assert k == 2
                field["location"] = location(obj, ref, read, links)
            elif dest in GOT:
                role, target = GOT[dest]
                assert k == 9 and role in ref.name and links[dest] == target and target in fdes
                field["resolved"] = links[dest]
            else:
                assert dest == UNWIND and k == 4 and ref.name == "_Unwind_Resume"
                field["plt_slot"] = slot
            fields.append(field)
        native = read(a, n)
        metrics = check(a, raw, fields, table, native, lsda)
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
        item.update(tag=tag, source_offset=0, edges=PATHS[a], cfi=cfi)
        rows.append(item)
        blob = raw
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
                relocs = obj.get_section_by_name(".rela"+sec.name)
                for q in relocs.iter_relocations() if relocs else ():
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
        shape = "dated signed pair"
        w = dict(id=f"node115-dated-seq-element-{a:x}", component="foundation", dependency="vendored-crates", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} MessagePack {shape} probe ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO rmp-serde serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, decoded caller stride and two calls, decoded CFI and raw LSDA, equal-size compiler symbol",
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
