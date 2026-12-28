"""RE-001 #3929. Timestamped signed transaction pair MessagePack FDE in the unassigned S3 residual."""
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
ROOT, RES = 0x530ffc0, 0x5963a10
SIGNED, FREE, CLEAN, UNWIND = 0x64e22c0, 0x64df4a0, 0x64df4c0, 0x63f0a50
GOT = {SIGNED: ("signed", 0x176a1f0), FREE: ("_rjem_sdallocx", 0x635de30),
       CLEAN: ("panic_in_cleanup", 0x1680cab)}
CLONE, DROP, WIRE = 0x5acd160, 0x5b1ccc0, 0x5b64380
CALL = {RES: "do_reserve_and_handle", 0x57cee80: "write_array_len",
        CLONE: "clone..Clone$GT$5clone", DROP: "drop..Drop$GT$4drop",
        WIRE: "pair..Wire$GT$9serialize", 0x57cfd20: "write_uint",
        0x5321780: "17serialize_element", 0x5325140: "3end"}
DESTS = {ROOT: [0x5321780, CLONE, SIGNED, DROP, 0x57cee80, 0x57cfd20, FREE,
                CLONE, SIGNED, WIRE, DROP, 0x5325140, FREE, RES, DROP, CLEAN, FREE, UNWIND]}
SITES = [0x52e14bc, 0x52e16bb, 0x52e175f, 0x52e179d]
PATHS = {ROOT: [(0x52e0e50, site, ROOT) for site in SITES] + [
    (0x531d2b0, 0x531d2f5, ROOT), (ROOT, 0x531003b, 0x5321780),
    (0x5321780, 0x5321866, 0x5307170), (WIRE, 0x5b64423, 0x4f012f0),
    (WIRE, 0x5b64443, 0x5b69bb0)]}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Timestamped signed transaction pair at 0x530ffc0', '', 'Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference 8eca1a963a. Static only, linked ELF virtual addresses.', 'Can the 352-byte sequence entry be explained by the time serializer', 'and the known signed transaction conversion?', '', '## Observations', '', 'The S3 ledger leaves attribution empty. FDE 0x13422b8 covers the', '.text interval [0x530ffc0, 0x5310285). [check.py](check.py) decodes', 'the following edges from their enclosing FDE starts.', '', '* The sequence at 0x52e0e50 calls this writer at 0x52e14bc, 0x52e16bb,', '  0x52e175f and 0x52e179d. The advances at 0x52e16d0, 0x52e1774 and', '  0x52e17c7 are 0x160 bytes. Another call is at 0x531d2f5 in 0x531d2b0.', '* The writer emits 0x92 at 0x530fffc on the immediate pair path.', '  The first item goes through 0x5321780 to 0x5307170, with the T separator', '  at 0x53071e1. This is also the time element in the', '  [address/time pair](../RE-001-node115-borrowed-pair-rmp/).', '* The add at 0x531004b advances to +16. Both the byte-buffer test and', '  the ordinary writer call 0x5acd160 then go through GOT 0x64e22c0', '  at 0x53100aa and 0x5310166. Its RELATIVE addend is the', '  [signed envelope conversion](../RE-011-node115-evm-signed-wire-176a1f0/)', '  at 0x176a1f0. The first path drops the result then flushes the buffered', '  prefix through 0x57cee80 and 0x57cfd20. The ordinary path calls 0x5b64380.', '  Both paths and the unwind cleanup call 0x5b1ccc0.', '* At 0x5b643c3 the nested writer takes +224 as the first field.', '  The immediates at 0x5b643f5 and 0x5b64403 spell signature. The second', '  key uses 11 bytes at 0x93eab6 (transaction), followed by the call at', '  0x5b64443. This distinguishes the converted record from the input.', '', '## Interpretation and comparison', '', "The matched compiler symbol belongs to serde_core's Serialize for &T.", 'The registration uses foundation with dependency vendored-crates.', '[pair.rs](pair.rs) adapts the MIT borrowed pair probe, with chrono time,', 'a 336-byte envelope model aligned to 16 bytes and a 304-byte wire model. The integer', 'arrays model storage only. Cloning, converting and destroying the value', 'are unresolved Rust ABI boundaries. The helper model describes the field', 'order and offsets. It does not establish the nested payload encoding.', 'No input or key is needed and neither binary is executed.', '', 'A single-field wire newtype gave 721 bytes at four codegen units.', 'Two named fields gave 698 at two units, omitting two reserve arguments.', 'At four units the full 709-byte body matches in two builds.', '[records.json](records.json) retains hashes, unplaced differences and', 'operand bindings. 648 bytes agree raw and all 637 outside twelve PLT32', 'and six GOTPCREL fields agree. Each field is four bytes with addend -4.', 'The checker verifies direct destinations, three GOT targets, the unwind', 'import, 16 decoded relative-PC CFI rows and all 60 LSDA bytes at 0x3a2a30.', 'It rejects one bit flip per code and LSDA byte plus truncation, 770 controls.', '', '[offline.log](offline.log) shows tuple end and reserve matching outside', 'their own operands. Six other direct helper extents differ. No helper,', 'caller, linked relocation, physical unwind, data, vtable or whole-ELF', 'identity credit. No vtable call observed in the compared function. No', 'gate change. Next investigate the transaction variant serializer reached', 'via 0x5b69bb0 with its own owner and scope.', '', '## Replay', '', 'Linux AMD64, rustc 1.95.0 (59807616e), opt-level 3, checked overflow,', 'ThinLTO, four CGUs, import limit 100, locked offline RE-006 TWAP harness.', 'Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and GNU readelf 2.42.', 'The checker adapts the borrowed pair packet. Initial capture used --record', 'then --register and make catalogue. Replay ignores symbol disambiguators.', '', '```sh', 'set -e', 'p=research/work-items/RE-001-node115-dated-signed-pair', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for d in work/dated-a work/dated-b; do', '    python3 -B "$p/check.py" --check "$d" >"$d.log"', '    diff -u "$p/offline.log" "$d.log"', 'done', 'python3 tools/byte_window_overlaps.py', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['7246252c18fce16d0e1b100cfb615eac11626cf0b07c119be8b3fc6cbf768db9  README.md', '5b576493254c332bd33e62c6108aede8d4d736f9f1839d1e7c816088500ed25e  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'afef89906b2ff510ba17a27ba43c765831736ad9574d29a6c289b3810f81e0d2  objects.bin', 'afa185dec6e8291a642428412077d93ba120f6deb9edda7a4a7d0d8fdddcee62  offline.log', '274d52b0ba2feb9f9f905e07618729686418b51d1b48f258cb20537aaf4c83be  pair.rs', 'c911984c441e6434944a6aef92b1a69e915c8d1ad3c79b2bceaa8f0c52187b14  records.json']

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
    targets = dict(frames(prior.NODE, {(a, fdes[a]["end"]) for a in PATHS}))
    rows, blob, helpers, rejected = [], b"", {}, 0
    for a, dests in DESTS.items():
        bound = {}
        directory = "dated-pair"
        defs = {}
        for path in (out / directory).glob("pair.pair.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym.name:
                    defs[sym.name] = (path, obj, sym)
        fde = fdes[a]
        n = fde["end"]-a
        assert fde["section"] == ".text" and fde["lsda"] == 0x3a2a30
        assert ledger[a] == fde["end"] == 0x5310285
        def insns_at(base):
            return {i.address: i for i in prior.insns(read(base, fdes[base]["end"]-base), base)}
        row = insns_at(ROOT)
        assert fde["fde"] == 0x13422b8
        assert row[0x530fffc].op_str == "byte ptr [rax + rsi], 0x92"
        assert row[0x531004b].op_str == "r15, 0x10"
        parent = insns_at(0x52e0e50)
        assert [i.address for i in parent.values() if i.mnemonic == "call" and i.op_str == hex(ROOT)] == SITES
        for site in (0x52e16d0, 0x52e1774, 0x52e17c7):
            assert parent[site].mnemonic == "add" and parent[site].op_str == "rbx, 0x160"
        assert insns_at(0x5307170)[0x53071e1].op_str == "esi, 0x54"
        wire = insns_at(WIRE)
        assert wire[0x5b643c3].op_str == "r12, [r14 + 0xe0]"
        assert wire[0x5b643f5].op_str == "rcx, " + hex(int.from_bytes(b"signatur", "little"))
        assert wire[0x5b64403].op_str.endswith(", 0x65")
        assert prior.target(wire[0x5b6442e]) == 0x93eab6 and wire[0x5b64438].op_str == "ecx, 0xb"
        assert read(0x93eab6, 11) == b"transaction"
        plt = elf.get_section_by_name(".rela.plt")
        names = elf.get_section(plt["sh_link"])
        slot = prior.target(prior.insns(read(UNWIND, 6), UNWIND)[0])
        assert [names.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
                if r["r_offset"] == slot] == ["_Unwind_Resume"]
        tag = "serde_core Serialize for &T"
        selector = "$RF$T"
        key = "serde_core..ser..Serialize$u20$for$u20$" + selector + "$GT$9serialize"
        name, = [s for s in defs if key in s and defs[s][2]["st_size"] == n]
        path, obj, sym = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        assert sym["st_value"] == 0 and len(raw) == sym["st_size"] == n, (name, len(raw), n)
        table = obj.get_section_by_name(".gcc_except_table."+name).data()
        assert len(table) == 60 and not obj.get_section_by_name(".rela.gcc_except_table."+name)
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
        shape = "time/signed transaction"
        w = dict(id=f"node115-dated-signed-pair-{a:x}", component="foundation", dependency="vendored-crates", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} MessagePack {shape} pair probe ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO serde_core serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, five decoded caller sites, decoded CFI and raw LSDA, equal-size compiler symbol",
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
