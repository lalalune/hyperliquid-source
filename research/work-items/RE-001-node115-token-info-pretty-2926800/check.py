"""RE-001 #3923. Second pretty JSON TokenInfo writer of #115 (0x2926800), sibling of 0x5a288f0."""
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
ROOT, RES, KEY = 0x2926800, 0x231e050, 0x26077c0
PANIC, ADD, SYNTAX = 0x64df730, 0x64df520, 0x64e0b08
LOC = {0x6433bb0: (664, 42), 0x6440c20: (2022, 9)}
LITERAL = {0x4592b8: b"deployer", 0x45a1e4: b"spec", 0x5fea60: b"spots", 0x5fea65: b"deploy_time",
           0x5fea70: b"deploy_gas_wei", 0x452720: b"deploy_gas_token", 0x5fea9e: b"non_circulating_users",
           0x5f2167: b"internal error: entered unreachable code"}
TAIL = {0x293b5e0: (0x5fea7e, b"evm_contract"), 0x293aee0: (0x5fea8a, b"full_name"),
        0x293b4a0: (0x5fea93, b"seeded_usdc"), 0x293b0f0: (0x5feab3, b"deployer_trading_fee_share"),
        0x293b130: (0x5feacd, b"frozen_users"), 0x293b030: (0x5fead9, b"annotation")}
CALL = {KEY: "serialize_key", 0x2927c10: "TokenSpec", RES: "do_reserve_and_handle", 0x2506190: "collect_str",
        0x293bcc0: "3end", **dict.fromkeys(TAIL, "5field"),
        **dict.fromkeys([0x2595b00, 0x2591810, 0x2597070, 0x259bc50, 0x2594f30], "serialize_entry")}
SLOT = {PANIC: ("panicking5panic", 0x1680e60), SYNTAX: ("6syntax", 0x5c54800),
        ADD: ("panic_const_add_overflow", 0x1681da0)}
DESTS = {ROOT: [0x4592b8, 0x2595b00, 0x45a1e4, KEY, 0x2927c10, 0x5fea60, 0x2591810, 0x5fea65,
                KEY, 0x2506190, 0x5fea70, 0x2597070, 0x452720, 0x259bc50, 0x293b5e0, 0x293aee0, 0x293b4a0,
                0x5fea9e, 0x2594f30, 0x293b0f0, 0x293b130, 0x293b030, 0x293bcc0,
                SYNTAX, RES, 0x5f2167, 0x6433bb0, PANIC, RES, RES, 0x6440c20, ADD]}
PATHS = {ROOT: [(0x25457c0, 0x254592f, ROOT)]}


EXPECTED_README_MD_EXACT = ['# RE-001 #3923 · Second pretty-JSON TokenInfo writer (0x2926800)', '', 'Component assets. Linux x86-64 hl-node #115, SHA-256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static ELF VAs; the node is never run.', 'One complete .text FDE [0x2926800, 0x2926b57), 855 B, no LSDA. It was on the abci-p01 part list (address', 'proximity only); the keys and callees make it the spot token record (TokenInfo) Serialize of assets.', '', '## Observations', '', '- The parent 0x25457c0 (a pretty collection writer, registered as node115-dcopy-25457c0) calls it at 0x254592f.', '- 0x293bcc0, the out-of-line SerializeStruct::end it calls, writes a newline and the indent string: the formatter', '  is serde_json PrettyFormatter. This is a second copy of the pretty writer next to 0x5a288f0', '  ([RE-001-node115-token-info-pretty](../RE-001-node115-token-info-pretty/)), compiled in another codegen unit.', '- Field order and keys: deployer, spec, spots, deploy_time, deploy_gas_wei, deploy_gas_token inline; evm_contract,', '  full_name, seeded_usdc through 55-byte out-of-line serialize_field copies with the key folded in; then', '  non_circulating_users inline (direct call of serialize_entry 0x2594f30); then deployer_trading_fee_share,', '  frozen_users, annotation (only when present) out of line, and end out of line.', '', '## Result', '', '[replies.rs](replies.rs), built by [build.sh](build.sh) (rustc 1.95.0, -O, overflow checks, ThinLTO, 16 codegen', 'units, the locked RE-006 harness dependencies and serde_json 1.0.154 with serialize_key held out of line), compiles', 'to an 855-byte TokenInfo Serialize that equals the target in all 727 bytes outside its 32 four-byte relocation', 'fields (736 / 855 raw-equal). [check.py](check.py) decodes every field of the target: 21 call targets, each resolved', 'to the same role as the source symbol (serialize_entry x5, serialize_key x2, TokenSpec, collect_str, six field', 'helpers with their keys checked inside the helper, end, reserve x3), 3 GOT slots (panic, Error::syntax,', 'add-overflow; their R_X86_64_RELATIVE targets checked), 8 literals and the two panic Locations', '(serde_json/src/ser.rs 664:42 and 2022:9). The 14 interpreted CFI rows agree. Flipping the low bit of each byte, or', 'dropping the last byte, is rejected (856 / 856 controls). Relocation values come from #115 itself; this packet', 'does not link.', '', '## Inferences and probe settings (not claims about the original source)', '', 'The source is a model. Call boundaries were reproduced with probe settings, listed in [offline.log](offline.log):', 'an inline-never generic field helper for the out-of-line fields, an inline-never end wrapper, a UserSets record so', 'the set entry writer has three callers (as 0x2594f30 has), and the fee share passed as a reference to a reference', 'so the single-caller helper keeps a pointer argument. With those the root body matches; the helpers do not all', 'match (fee helper 193 B against 55 B, serialize_key 522 against 520, collect_str 306 against 316, four', 'serialize_entry extents differ). No helper credit: every callee is already registered by other packets.', '', 'Credit: 1 new window, 855 B (node115-token-info-pretty-second-2926800 in research/byte-windows/fp-assets.json).', 'No gate change.', '', '## Reproduce', '', 'From the repository root (Python 3.12, pyelftools, Capstone, rustc 1.95.0):', '', '    python3 research/work-items/RE-001-node115-token-info-pretty-2926800/check.py --check OUTDIR', '    python3 tools/run_tests.py --only tests/test_assets_token_info_pretty_second_115.py']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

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

    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    defs = {}
    for path in (out / "toke").glob("replies.*.rcgu.o"):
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
        assert fde["end"] == 0x2926b57
        tag = "TokenInfo"
        name, = [s for s in defs if "replies.."+tag+"$u20$as" in s and defs[s][2]["st_size"] == n]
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
            if dest in CALL:
                if not ref.name:
                    field["symbol"] = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                assert k == 4 and CALL[dest] in field["symbol"] and dest in fdes
                assert bound.setdefault(dest, field["symbol"]) == field["symbol"]
            elif dest in SLOT:
                role, addr = SLOT[dest]
                assert k == 9 and role in ref.name and links.get(dest) == addr
                field["resolved"] = addr
            else:
                owner = obj
                if ref["st_shndx"] == "SHN_UNDEF":
                    _, owner, ref = defs[ref.name]
                data = owner.get_section(ref["st_shndx"])
                pos = ref["st_value"]
                assert k == 2
                field["section"] = data.name
                if dest in LOC:
                    local = data.data()[pos:pos+24]
                    _, length, line, column = struct.unpack("<QQII", local)
                    _, size, tl, tc = struct.unpack("<QQII", read(dest, 24))
                    assert (line, column) == (tl, tc) == LOC[dest]
                    rr = owner.get_section_by_name(".rela"+data.name)
                    ptr, = [q for q in rr.iter_relocations() if q["r_offset"] == pos]
                    assert ptr["r_info_type"] == 1
                    symbol = owner.get_section(rr["sh_link"]).get_symbol(ptr["r_info_sym"])
                    start = symbol["st_value"] + ptr["r_addend"]
                    filename = owner.get_section(symbol["st_shndx"]).data()[start:start+length]
                    assert filename.endswith(b"serde_json/src/ser.rs")
                    assert read(links[dest], size).endswith(b"serde_json/src/ser.rs")
                    field.update(line=line, column=column, source="serde_json/src/ser.rs")
                else:
                    literal = LITERAL[dest]
                    assert data.data()[pos:pos+len(literal)] == literal == read(dest, len(literal))
                    field["literal"] = literal.decode()
            fields.append(field)
        native = read(a, n)
        metrics = check(a, raw, fields, b"", native, b"")
        print(hex(a), n, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"], "fixed")
        item = dict(start=a, end=a+n, fde=fde["fde"], symbol=name, relocations=fields,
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
    for dest, symbol in bound.items():
        _, obj, sym = defs[symbol]
        sec = obj.get_section(sym["st_shndx"])
        x, y = sec.data(), read(dest, fdes[dest]["end"]-dest)
        h = dict(role=CALL[dest], source_size=len(x), target_size=len(y),
                 source_sha256=sha(x), target_sha256=sha(y))
        if dest in TAIL:
            va, key = TAIL[dest]
            assert read(va, len(key)) == key
            assert any(i.mnemonic == "lea" and i.address+i.size+i.disp == va
                       for i in prior.insns(y, dest))
            h.update(key=key.decode(), literal=va)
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
        w = dict(id=f"node115-token-info-pretty-second-{a:x}", component="assets", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} pretty JSON Serialize, second copy ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO assets serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, token_infos edges and decoded CFI, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        assert hits == [w] or (mode == "--register" and not hits)
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/fp-assets.json", evidence=pins)
    else:
        assert pins.items() <= reg["evidence_sha256"].items()


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    main()
