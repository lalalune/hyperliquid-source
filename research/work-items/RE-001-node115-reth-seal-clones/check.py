"""Check header sealing and hardfork clone probes on the static #115 ELF."""
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE.parent / "RE-001-node115-genesis-account-cleanup"))
from rebuild import prior, sha, fde_extents, check, load, upsert_windows, summarize

DATA, DOC = HERE / "objects.bin", HERE / "records.json"
SEAL, REF, VALUE = 0x5bd43f0, 0x5bd4490, 0x5bd44c0
CLONE = [("_rjem_malloc", 0x64df480), ("handle_alloc_error", 0x64df490)]
CASES = {
    SEAL: (0x5bd4478, "seal genesis header with cached hash",
           [("hash_slow", 0x64df880), ("memcpy", 0x64df508),
            ("_Unwind_Resume", 0x63f0a50), ("panic_in_cleanup", 0x64df4c0)]),
    REF: (0x5bd44b9, "hardfork reference erased box clone", CLONE),
    VALUE: (0x5bd44e8, "hardfork value erased box clone", CLONE),
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Sealing the genesis header and cloning hardfork objects', '', 'Linux x86-64 node #115 ELF SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base 33bcdcf2be plus the adjacent account cleanup and Genesis probes.', 'Three S3 empty-attribution extents in the reth chain builder area.', 'Foundation allocation, vendored-crates dependency.', '', '## Observed in the ELF', '', 'All addresses are VAs with exclusive ends. [records.json](records.json)', 'retains hashes, object offsets, raw differences, every relocation and', 'destination. The verifier checks full FDE extents, object symbol lengths,', 'the caller or both vtables, and dynamic relocation records.', '', '* The chain builder 0x5bccf90 passes two stack addresses and calls', '  [0x5bd43f0, 0x5bd4478) at 0x5bcd535. At 0x5bd4402 the GOT slot', '  0x64df880 resolves to 0x1426dc0, registered as alloy-consensus', '  Header::hash_slow. The result goes to a stack buffer. memcpy moves', '  0x300 bytes into the result, then 32 hash bytes land at +0x309', '  after a word of 2 and a byte of 1. On unwind the call at 0x5bd4467', '  uses slot +32 of the vtable from header offset +64. The 28-byte', "  exception table at 0x3fc9fc equals the object's full table.", '* [0x5bd4490, 0x5bd44b9) and [0x5bd44c0, 0x5bd44e8) each load', '  one value, allocate its size (8 and 1 respectively), store it,', '  and dispatch to handle_alloc_error on null. Neither FDE has an LSDA.', '  The callers are indirect. Each body occurs in two vtables, including', '  as the +32 entry at 0x64be690 and 0x64be970 respectively. The', '  +40 entries point back to the shorter tables. The +48 methods', '  0x5bd4370 and 0x144dcd0 index two separate sets of 25 identical', '  hardfork names (Frontier through Amsterdam). The first method', '  dereferences a pointer before reading the tag. The second reads', '  the tag directly. The verifier checks all 50 name strings and the', "  tables' size and alignment fields. The latter table also appears in", '  [the fee-history analysis](../RE-011-node115-fee-history-base-fee-params/).', '', '## Inference and build', '', 'A 768-byte header stand-in containing bytes::Bytes at +64 and a populated', 'once_cell::sync::OnceCell of a 32-byte hash reproduces the first body.', 'The external Rust hash declaration is an unresolved call boundary. A', 'std::sync::OnceLock::from trial produced 335 bytes instead of 136.', 'The other bodies fit erased clone operations for a borrowed and owned', 'hardfork tag. The probe uses &u8 and u8. Without ThinLTO a library probe', 'retained the allocation shim and yielded 47 and 46 bytes respectively.', '', 'Linux x86-64, Rust/Cargo 1.95.0, GNU ar 2.42, Python 3.12.3,', 'Capstone 5.0.7 and pyelftools 0.33. [build.sh](build.sh) uses the', 'locked adjacent Genesis manifest for bytes 1.11.1 and tikv-jemallocator', "0.6.0 and the repository's once_cell 1.21.4 source. The seal probe", 'is an rlib. The clone probe is built with ThinLTO and saved objects.', 'Only unlinked compiler sections are compared. No executable is run.', '', '```sh', 'p=research/work-items/RE-001-node115-reth-seal-clones', 'for d in work/seal-a work/seal-b; do', '  python3 -B "$p/check.py" --check "$d" >"$d.log"', '  diff -u "$p/offline.log" "$d.log"', 'done', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 tools/byte_window_overlaps.py', 'make verify catalogue-check', '```', '', 'Generation uses --record then --register in place of --check, followed by', 'make catalogue. The verifier shares the static checks in the adjacent', 'account cleanup packet.', '', '## Results and limitations', '', 'Two builds agree on 3/3 relocation-qualified comparisons, 0/3 raw equal.', '193/217 bytes match raw and 185/185 outside eight 4-byte GOTPCREL or', 'PLT32 fields with addend -4. All eight destinations checked, including', 'the resume PLT import, memcpy, allocator, error and cleanup slots.', 'Each body rejects a changed instruction, a redirected call and a', 'one-byte truncation. The log records these controls.', '', 'The header fields outside cleanup, concrete Rust types, exact crate', 'revisions, Bytes destructor target and complete CFI remain open. No', 'separate credit for any callee. No gate change. Next reconstruct how', 'the builder at 0x5bccf90 chooses the header before this call.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['8e6b025cdd6de3b487f29ea982b64a545d484300e1a6047c58cafcd86a1721f7  README.md', 'f564b382bb9643975db1fa93a309bbd6f541fb9062a47dfe7931d1f49708c16c  build.sh', '0a7ef57bba378fa652980e3f4c4ff7f436e20745bda860f63cab9d4578ff8fb6  dup.rs', 'e2204e719f4d8df626a2be64c8c6ace46828515bff434b56c322e1e5501c343f  seal.rs', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'd26605518b1bc583625f47e11254ca07506914786e63ab3782ee22a656cf49b2  offline.log', 'd21e8a7467a081b138a9974c3963209ec5cc0e751e6234be48e16afe333b0259  objects.bin', 'cd3b787b1a10be98744029ee519983493f374bfc54f8124e04915d7d3f882041  records.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def build(out):
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    lib = out / "libseal.rlib"
    objects = [p.read_bytes() for p in out.glob("dup.dup.*.rcgu.o")]
    objects.extend(subprocess.check_output(["ar", "p", lib, m]) for m in
                   subprocess.check_output(["ar", "t", lib], text=True).splitlines() if m.endswith(".o"))
    symbols = {}
    for data in objects:
        obj = ELFFile(io.BytesIO(data))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym["st_size"] or (sym.name != "seal" and "9clone_box" not in sym.name):
                continue
            assert sym["st_info"]["type"] == "STT_FUNC" and sym.name not in symbols
            sec = obj.get_section(sym["st_shndx"])
            assert not sym["st_value"] and sym["st_size"] == sec.data_size
            fields = []
            rels = obj.get_section_by_name(".rela" + sec.name)
            if rels:
                table = obj.get_section(rels["sh_link"])
                for r in rels.iter_relocations():
                    target = table.get_symbol(r["r_info_sym"])
                    name = target.name or obj.get_section(target["st_shndx"]).name
                    fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                       symbol=name, addend=r["r_addend"]))
            lsda = obj.get_section_by_name(".gcc_except_table." + sym.name)
            symbols[sym.name] = sec.data(), fields, lsda.data() if lsda else None
    return symbols


def run(out):
    image = prior.NODE.read_bytes()
    assert sha(image) == prior.SHA
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    def body(a):
        return read(a, fdes[a]["end"]-a)

    def word(a):
        return int.from_bytes(read(a, 8), "little")

    dyn = elf.get_section_by_name(".rela.dyn")
    got = {k: v for k, kind, v in struct.iter_unpack("<QQq", dyn.data()) if kind == 8}
    for slot, dest in [(0x64df880, 0x1426dc0), (0x64df4c0, 0x1680cab),
                       (0x64df480, 0x6355830), (0x64df490, 0x141e251)]:
        assert got[slot] == dest
    for sec, slot, name in [(dyn, 0x64df508, "memcpy"), (elf.get_section_by_name(".rela.plt"),
                             prior.target(prior.insns(read(0x63f0a50, 6), 0x63f0a50)[0]), "_Unwind_Resume")]:
        table = elf.get_section(sec["sh_link"])
        assert [table.get_symbol(r["r_info_sym"]).name for r in sec.iter_relocations()
                if r["r_offset"] == slot] == [name]
    site, = [i for i in prior.insns(body(0x5bccf90), 0x5bccf90) if i.address == 0x5bcd535]
    assert site.mnemonic == "call" and prior.target(site) == SEAL
    names = ("Frontier Homestead Dao Tangerine SpuriousDragon Byzantium Constantinople Petersburg "
             "Istanbul MuirGlacier Berlin London ArrowGlacier GrayGlacier Paris Shanghai Cancun Prague "
             "Osaka Bpo1 Bpo2 Bpo3 Bpo4 Bpo5 Amsterdam").split()
    for vt, width, clone, method, lens, ptrs in [
            (0x64be690, 8, REF, 0x5bd4370, 0x940b88, 0x64be870),
            (0x64be970, 1, VALUE, 0x144dcd0, 0x45a5d0, 0x63f5e08)]:
        assert got[vt+0x28] == vt-32 and got[vt+0x30] == method
        for base, off in [(vt, 0x20), (vt-32, 0x18)]:
            assert word(base) == 0 and word(base+8) == word(base+16) == width and got[base+off] == clone
        assert [prior.target(i) for i in prior.insns(body(method), method) if i.mnemonic == "lea"] == [lens, ptrs]
        assert [read(got[ptrs+8*i], word(lens+8*i)).decode() for i in range(len(names))] == names
        print(hex(vt), width, hex(clone), hex(method), len(names), "fork names")
    symbols = build(out)
    records, blob = [], bytearray()
    for a, (end, label, expected) in CASES.items():
        assert fdes[a]["end"] == end and fdes[a]["section"] == ".text"
        key, = [s for s, (b, _, _) in symbols.items() if len(b) == end-a and (s == "seal") == (a == SEAL)]
        raw, fields, table = symbols[key]
        for r, (symbol, dest) in zip(fields, expected, strict=True):
            assert symbol in r["symbol"] and r["kind"] == (4 if symbol == "_Unwind_Resume" else 9)
            assert r["addend"] == -4 and raw[r["offset"]:r["offset"]+4] == bytes(4)
            r["destination"] = dest
        native = body(a)
        lsda = None
        if a == SEAL:
            assert fdes[a]["lsda"] == 0x3fc9fc and len(table) == 28
            lsda = read(0x3fc9fc, len(table))
        else:
            assert fdes[a]["lsda"] is None and table is None
        m = check(a, raw, fields, table, native, lsda)
        print(hex(a), hex(end), sha(raw), m)
        for off, reason in [(0, "instruction"), (fields[0]["offset"], "destination"), (None, "extent")]:
            bad = bytearray(native)
            if off is None:
                bad.pop()
            else:
                bad[off] ^= 1
            try:
                check(a, raw, fields, table, bad, lsda)
            except AssertionError as e:
                assert str(e) == reason
                print("rejected", reason, off)
            else:
                raise AssertionError("corruption accepted")
        records.append(dict(start=a, end=end, label=label, symbol=key, source_offset=len(blob),
                            target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=m,
                            relocations=fields, lsda=lsda.hex() if lsda else None))
        blob.extend(raw)
    summary = summarize([r["comparison"] for r in records])
    print(prior.SHA, summary)
    return bytes(blob), dict(target_sha256=prior.SHA, records=records, summary=summary)


def main():
    action, directory = sys.argv[1:]
    assert action in ("--record", "--register", "--check")
    blob, doc = run(Path(directory))
    artifact = (json.dumps(doc, indent=2)+"\n").encode()
    if action == "--record":
        DATA.write_bytes(blob)
        DOC.write_bytes(artifact)
        return
    assert DATA.read_bytes() == blob and DOC.read_bytes() == artifact
    pins = {str(DATA): sha(blob), str(DOC): sha(artifact)}
    current = load()
    for i, r in enumerate(doc["records"]):
        a, end = r["start"], r["end"]
        label = r["label"]
        w = dict(id=f"node115-reth-header-{a:x}", label=f"{label} (layout probe, 0x{a:x})",
                 component="foundation", dependency="vendored-crates", target="node115", start=a, end=end,
                 target_body_sha256=r["target_body_sha256"], evidence=str(DOC),
                 source=dict(path=str(DATA), encoding="binary", offset=r["source_offset"], length=end-a,
                             body_sha256=r["source_body_sha256"]),
                 source_kind="Rust 1.95.0 reth header and fork layout probe",
                 boundary_basis="Complete #115 FDE, equal-size symbol and checked LSDA presence",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in current["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if action == "--register":
            assert hits in ([], [w]), hits
            upsert_windows([w], shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
        else:
            assert hits == [w] and pins.items() <= current["evidence_sha256"].items()


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
