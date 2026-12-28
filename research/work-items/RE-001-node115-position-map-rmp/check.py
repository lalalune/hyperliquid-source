"""RE-001 #3929. Position map MessagePack FDE in the unassigned S3 residual."""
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
ROOT, RES, EQ = 0x517c850, 0x5963a10, 0x4e05fe0
DROP, PANIC, UNWIND = 0x4e4e610, 0x64df4c0, 0x63f0a50
CALL = {EQ: "PartialEq", RES: "do_reserve_and_handle", DROP: "drop_in_place",
        0x57cdfd0: "write_map_len", 0x57cee80: "write_array_len",
        0x52b7da0: "collect_seq", 0x57cfd20: "write_uint"}
DESTS = {ROOT: [EQ, 0x57cdfd0, 0x57cee80, EQ, 0x52b7da0, 0x57cfd20,
                RES, RES, RES, RES, DROP, PANIC, DROP, UNWIND, PANIC]}
PATHS = {ROOT: [(0x4d70b50, 0x4d70b99, EQ), (0x4d70b50, 0x4d70d05, EQ),
                (0x4d70b50, 0x4d70d68, ROOT), (0x4d70b50, 0x4d70fc2, 0x4d77290),
                (0x52b7da0, 0x52b7f1b, 0x5313140),
                (0x517cb90, 0x517cbc5, EQ), (0x517cb90, 0x517cc4a, EQ),
                (0x517cb90, 0x517cdf7, DROP), (0x517cb90, 0x517ce0a, DROP),
                (0x517ce20, 0x517ce53, EQ), (0x517ce20, 0x517cef2, EQ),
                (0x517ce20, 0x517d131, DROP), (0x517ce20, 0x517d146, DROP)]}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · PositionMap MessagePack writer at 0x517c850', '', 'Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base 8faabd0d99. This packet covers one empty-attribution S3 residual', 'in the risk shard. The question is whether the outer user-state field', '`p` writes a default-elided map and a second, independently optional word.', '', '## Observations', '', 'The .text FDE at 0x1327904 spans [0x517c850, 0x517cb85). Its LSDA starts', 'at 0x392914. The [fee-volume caller](../RE-001-node115-fee-volume-writers/)', 'at 0x4d70b50 tests its leading map via 0x4e05fe0 at 0x4d70b99 and 0x4d70d05.', 'It writes key p at 0x4d70d52 and passes the original state pointer through', '0x4d70d62 to the call at 0x4d70d68. The same caller writes S and calls', 'the scaled/raw pair writer 0x4d77290 at 0x4d70fc2. These are decoded', 'instruction boundaries. The outer state also carries fee volumes.', '', 'Two [trading-state encoders](../RE-002-node115-trading-state-encoders/)', 'identify the leading field more specifically. Both PositionMap siblings', 'use the same equality and drop destinations as this writer. The checker', 'decodes equality calls at 0x517cbc5, 0x517cc4a, 0x517ce53 and 0x517cef2,', 'and cleanup calls at 0x517cdf7, 0x517ce0a, 0x517d131 and 0x517d146. The', 'prior PerpUserState model has the same p and S fields. I follow its', 'components.json assignment of PositionMap to risk. Neither sibling', 'receives additional credit.', '', '| Site | Operation |', '| --- | --- |', '| 0x517c885, 0x517c90a | Compare the leading 32 bytes with a default map using 0x4e05fe0 |', '| 0x517c88f | Read the independent word at +0x20 |', '| 0x517c8a8, 0x517c8dc | Emit map or array length for zero, one or two included fields |', '| 0x517c950, 0x517ca22 | Named key p and sequence collector 0x52b7da0 on unequal map |', '| 0x517ca66, 0x517ca7a | Named key n and unsigned writer 0x57cfd20 on nonzero word |', '', 'The serializer byte at +0x1b controls key emission. The deque branch', 'scales indices by 9 then by 8. The collector advances one entry by 0x48', 'at 0x52b7f79 and calls 0x5313140 at 0x52b7f1b. The same stride was', '[compared independently](../RE-001-i3914-l1-map-eq-and-cmp-wave2/) for', 'the equality helper. Both the deque and tree cases feed a single iterator.', '', '## Reconstruction and controls', '', '[replies.rs](replies.rs) adapts the MIT iterator and map from', '[the token price probe](../RE-009-node115-abci-rmp-l1map-token-pxs-serialize-field/).', 'The prior model suggests a perp-to-position map and a count of open', 'positions. The probe uses layout models for the key and value of a', '72-byte entry and usize for n. The wire semantics of the nested values,', 'whether n counts open positions, and original type names remain open.', '', '[build.sh](build.sh) extracts the existing conditional key write into an', 'inline method in a scratch copy of vendored rmp-serde 1.3.0. The same', 'method applies to all fields. It preserves the named predicate, write,', 'error propagation and value order. With the stock dependency, 16 CGUs', 'gave 803 bytes. Six CGUs gave 821 with two differences outside relocations', 'in the p flag comparison. The extracted helper produced 821 with those', 'differences resolved. The extraction and build profile are probe choices.', '', 'Two builds agree on [objects.bin](objects.bin). [records.json](records.json)', 'retains hashes, raw differences, operand roles, destinations, caller edges,', 'CFI and helper comparisons. 769/821 bytes match raw. All 761 bytes outside', '13 PLT32 and two GOTPCREL four-byte operands match. Every addend is −4.', 'Both GOT references resolve to panic_in_cleanup at 0x1680cab. The unwind', 'PLT import is checked by name. All 14 decoded CFI rows agree after relative', 'PC and whitespace normalization. The 52 unrelocated exception-table bytes', 'agree exactly. The checker rejects a bit flip at every body and table byte', 'and a one-byte truncation, 874 controls in all.', '', 'The reserve and drop helpers agree outside their own operands. Equality,', 'map and array lengths, sequence collection and integer emission still differ', 'in extent as shown in [offline.log](offline.log). Helper identity, underlying', 'data, linked relocations, physical unwind encoding and whole-ELF identity', 'remain open. No vtable dispatch was observed here. No helper or gate credit.', '', '## Replay', '', 'Linux x86-64, rustc 1.95.0 (59807616e), ThinLTO, six CGUs, checked', 'overflow, opt-level 3, LLVM import limit 100. The locked RE-006 TWAP', 'harness supplies offline dependencies. Python 3.12.3, pyelftools 0.33,', 'Capstone 5.0.7 and GNU readelf 2.42. Initial capture used --record then', '--register and make catalogue. The checker adapts the Annotation writer', 'and nested user-map checkers. Symbol hash suffixes are ignored on replay.', 'No target or probe execution.', '', '```sh', 'set -e', 'p=research/work-items/RE-001-node115-position-map-rmp', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for d in work/fee-a work/fee-b; do', '    python3 -B "$p/check.py" --check "$d" >"$d.log"', '    diff -u "$p/offline.log" "$d.log"', 'done', 'python3 tools/byte_window_overlaps.py', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['1ed631a1851a89a509c77b45024f8de957e8f6545dcaa3041c96f79820d68d1f  README.md', '062693d053bd8d8caff5db542696e426a5a1ce36a99f381935ac9ba9ea67fcdc  replies.rs', '06f4092613e160bdb2fc9ab0ac4688b1642e4d130a3da9b3b2a2f5681c58aa91  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'bfdece27f42f9584d39a6d1c31ee23059612b6c84bc82d65fbf01eb7f5d8818f  objects.bin', '16d09975526f08bc932e993ced9cce5b705b1d0d147c966fac3bbce273b77071  records.json', '73d0e5b2dd8636f7b899bed651046a5c706b81d1c80424c08236f8a4e6dc969f  offline.log']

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
    dyn = elf.get_section_by_name(".rela.dyn")
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", dyn.data()) if k == 8}
    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    with (Path("research/work-items") / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(f, delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    defs = {}
    for path in (out / "fkeys").glob("replies.*.rcgu.o"):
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
        assert fde["section"] == ".text" and fde["lsda"] == 0x392914
        assert ledger[a] == fde["end"] == 0x517cb85
        def insns_at(base):
            return {i.address: i for i in prior.insns(read(base, fdes[base]["end"]-base), base)}
        parent = insns_at(0x4d70b50)
        for site, key in [(0x4d70d52, "p"), (0x4d70fac, "S")]:
            assert parent[site].mnemonic == "mov" and parent[site].op_str.endswith(hex(ord(key)))
        assert parent[0x4d70d62].op_str == "rsi, r12"
        assert insns_at(0x52b7da0)[0x52b7f79].op_str == "rcx, [rax + 0x48]"
        plt = elf.get_section_by_name(".rela.plt")
        names = elf.get_section(plt["sh_link"])
        slot = prior.target(prior.insns(read(UNWIND, 6), UNWIND)[0])
        assert [names.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
                if r["r_offset"] == slot] == ["_Unwind_Resume"]
        tag = "PositionMap"
        name, = [s for s in defs if "replies.."+tag+"$GT$9serialize" in s and defs[s][2]["st_size"] == n]
        path, obj, sym = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        assert sym["st_value"] == 0 and len(raw) == sym["st_size"] == n, (name, len(raw), n)
        table = obj.get_section_by_name(".gcc_except_table."+name).data()
        assert len(table) == 52 and not obj.get_section_by_name(".rela.gcc_except_table."+name)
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
            elif dest == PANIC:
                assert k == 9 and "panic_in_cleanup" in ref.name and links[dest] == 0x1680cab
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
        w = dict(id=f"node115-position-map-rmp-{a:x}", component="risk", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} p/n record MessagePack Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO risk serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, perp user state writer edge, decoded CFI and raw LSDA, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        assert hits == [w] or (mode == "--register" and not hits)
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/fp-risk.json", evidence=pins)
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
