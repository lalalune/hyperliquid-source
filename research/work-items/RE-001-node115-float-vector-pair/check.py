"""RE-001 #3929. Integer and floating-point vector pair MessagePack FDE in the unassigned S3 residual."""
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
ROOT, RES = 0x531a970, 0x5963a10
ALLOC, FREE, ERR, UNWIND = 0x64df480, 0x64df4a0, 0x64df498, 0x63f0a50
LOC, ADD = 0x64a46c8, 0x64df520
GOT = {ALLOC: ("_rjem_malloc", 0x6355830), FREE: ("_rjem_sdallocx", 0x635de30),
       ERR: ("handle_error", 0x141e264), ADD: ("panic_const_add_overflow", 0x1681da0)}
LEN = 0x57cee80
CALL = {RES: "do_reserve_and_handle", LEN: "write_array_len", 0x57cfd20: "write_uint",
        0x53206b0: "17serialize_element", 0x5306d60: "SerializeSeq$GT$3end",
        0x5325140: "SerializeTuple$GT$3end"}
DESTS = {ROOT: [0x53206b0, LEN, 0x57cfd20, FREE, LEN, RES, RES, ALLOC,
                RES, RES, RES, RES, 0x5306d60, 0x5325140, FREE, RES, RES, RES,
                LOC, ADD, ERR, UNWIND, FREE, FREE, UNWIND]}
PATHS = {ROOT: [(0x52b6e80, 0x52b70f3, ROOT), (0x52e0b20, 0x52e0c8b, ROOT),
                (0x52e0b20, 0x52e0d25, ROOT), (0x53206b0, 0x5320788, 0x57cfd20)]}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Integer and floating-point vector pair at 0x531a970', '', 'Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference dbd01714cd. Static ELF VAs. The S3 ledger left the owner empty.', 'Does this pair write an array of double-precision values, including', 'on the buffered fallback?', '', '## Observations', '', '[check.py](check.py) decodes the .text FDE at 0x1343fe8 spanning', '[0x531a970, 0x531afed). It checks the call at 0x52b70f3 in 0x52b6e80', 'and those at 0x52e0c8b and 0x52e0d25 in 0x52e0b20. It also checks the', 'following evidence against the linked image.', '', '* The immediate header is 0x92 at 0x531a9a7. The first element goes to', '  0x53206b0. At 0x532077f the helper loads a full word through its input', '  pointer and at 0x5320788 calls the unsigned writer 0x57cfd20.', '* For the second element the loads at 0x531aabe and 0x531aac2 use +8', '  and +16 for data and count. A shift by 32 at 0x531aac9 separates', '  lengths that fit u32. The known-length path calls 0x57cee80, handles', '  an optional peeked element, then advances by eight. The loop exits', '  before a payload load when empty.', '* The four marker stores at 0x531ab93, 0x531abe0, 0x531ad24 and 0x531ad69', '  all write 0xcb. Each has a 64-bit bswap at 0x531abab, 0x531abf8,', '  0x531ad46 and 0x531ad8d respectively. These are MessagePack float64', '  encodings on both paths. The fallback requests 128 bytes at 0x531ac7c.', '* The fallback compares the element count with u32::MAX at 0x531ada1', '  before incrementing. The overflow branch at 0x531ada4 reaches 0x531af6c.', '  It references Location 0x64a46c8, whose filename pointer relocates to', '  0x43ec7e ending in rmp-serde/src/encode.rs, line 525 column 17.', '  GOT 0x64df520 resolves to the addition overflow panic at 0x1681da0.', '', '## Interpretation and comparison', '', "The compiler symbol is serde_core's Serialize for (T0,T1). This belongs", 'to vendored-crates under the foundation allocation. [pair.rs](pair.rs)', 'uses a borrowed u64 key and an adapter collecting', 'an iterator over a borrowed Vec of f64. The L1Map probe comes from the', 'MIT token price and borrowed pair packets. It supplies a pair iterator.', 'Original key type, container identity and the meaning of the values', 'remain open.', '', 'The explicit collection adapter exposes the inner loop. With stock', 'rmp-serde 1.3.0 at import limit 300 the four-unit probe gave 1,716', 'bytes with a larger stack frame. [build.sh](build.sh) sets inline(always)', 'on UnknownLengthCompound::from in a disposable copy, preserving source', 'line numbers. At import limit 100, eight units gave 1,644 bytes and', 'three and four gave the match. These settings are probe choices.', '', 'Two builds reproduce [objects.bin](objects.bin). [records.json](records.json)', 'retains raw differences and all targets. 1,577/1,661 bytes agree raw.', 'All 1,561 outside the 17 PLT32, seven GOTPCREL and one PC32 fields agree.', 'Each is four bytes with addend -4. The checker verifies the CFI at 24', 'relative PCs and the 64 raw LSDA bytes at 0x3a3234. It rejects 1,726', 'controls, one bit flip per code and exception byte plus truncation.', 'The compiler filename differs in prefix and length. Separate Location', 'data, physical unwind, linked relocations and vtables receive no credit.', 'No vtable dispatch was observed. Five direct helpers match outside', 'their own operands. Array length differs in extent, 488 versus 291 bytes.', 'See [offline.log](offline.log). No helper, caller or identity gate credit.', 'Next resolve the key and series owner from both callers.', '', '## Reproduce', '', 'Linux AMD64, rustc 1.95.0 (59807616e), ThinLTO, opt-level 3, four', 'codegen units and checked overflow. Locked offline RE-006 TWAP harness', 'dependencies. Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and GNU', 'readelf 2.42. The checker adapts the dated pair and unsigned pair', 'packets. Capture used --record. Registration uses --register followed', 'by make catalogue. Symbol hash suffixes are ignored on replay.', 'No execution of the target or compiler probe.', '', '```sh', 'set -e', 'p=research/work-items/RE-001-node115-float-vector-pair', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for d in work/float-a work/float-b; do', '    python3 -B "$p/check.py" --check "$d" >"$d.log"', '    diff -u "$p/offline.log" "$d.log"', 'done', 'python3 tools/byte_window_overlaps.py', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['8b116fc839c3f77bb099ac3b24739555526e2a44f7e743b458ad1adb723b15e8  README.md', '5b0d18bcd0dc15a4e0d3204a2d3df413d190337136583508ff9f0134dd5e2a0c  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'c7981155aaee268d5a316508a7f0fb5cfad7226dd68d10c33038ad085af57dee  objects.bin', '1ee6eba1b4c95da0b5e286404beea9c405d8a0840bf19cae66dede2ae5c9cd08  offline.log', '014e13ed8bbe97fd3e2b59e0a21c03a8401cbff8504b5dc6d5ea060dfb4438e8  pair.rs', 'afe6d25c2bf8ec8646bebf1b90a5628b3dc3b095619929e8533e58df9cb4b7ef  records.json']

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
        directory = "float-pair"
        defs = {}
        for path in (out / directory).glob("pair.pair.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym.name:
                    defs[sym.name] = (path, obj, sym)
        fde = fdes[a]
        n = fde["end"]-a
        assert fde["section"] == ".text" and fde["lsda"] == 0x3a3234
        assert ledger[a] == fde["end"] == 0x531afed
        def insns_at(base):
            return {i.address: i for i in prior.insns(read(base, fdes[base]["end"]-base), base)}
        row = insns_at(ROOT)
        assert fde["fde"] == 0x1343fe8
        assert row[0x531a9a7].op_str == "byte ptr [rax + rsi], 0x92"
        assert insns_at(0x53206b0)[0x532077f].op_str == "rdx, qword ptr [rdx]"
        assert row[0x531aac9].op_str == "rax, 0x20"
        assert row[0x531ac7c].op_str == "edi, 0x80"
        assert row[0x531ada1].bytes.hex() == "83f8ff" and row[0x531ada4].op_str == "0x531af6c"
        for marker, swap in [(0x531ab93, 0x531abab), (0x531abe0, 0x531abf8),
                             (0x531ad24, 0x531ad46), (0x531ad69, 0x531ad8d)]:
            assert row[marker].mnemonic == "mov" and row[marker].op_str.endswith(", 0xcb")
            assert row[swap].mnemonic == "bswap" and row[swap].op_str.startswith("r")
        plt = elf.get_section_by_name(".rela.plt")
        names = elf.get_section(plt["sh_link"])
        slot = prior.target(prior.insns(read(UNWIND, 6), UNWIND)[0])
        assert [names.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
                if r["r_offset"] == slot] == ["_Unwind_Resume"]
        tag = "serde_core Serialize for (T0,T1)"
        selector = "$LP$T0$C$T1$RP$"
        key = "serde_core..ser..Serialize$u20$for$u20$" + selector + "$GT$9serialize"
        name, = [s for s in defs if key in s and defs[s][2]["st_size"] == n]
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
        shape = "u64/Vec<f64>"
        w = dict(id=f"node115-float-vector-pair-{a:x}", component="foundation", dependency="vendored-crates", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} MessagePack {shape} pair probe ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO serde_core serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, three decoded caller sites, decoded CFI and raw LSDA, equal-size compiler symbol",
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
