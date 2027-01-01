"""RE-001 #3929. Static gossip record producers and foundation writer comparisons."""
import csv
import io
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
load = runpy.run_path(str(ITEMS/"RE-008-node115-clocked-consensus-records/census.py"))["load"]
cert = load("listener-certificates", "compare.py")
event = load("event-writer", "census.py")
row = load("event-json-row", "census.py")
from vaults_registry_i3925 import load as windows, upsert_windows

ROWS = {
    0x2d4cea0: ("evm_kvs", 0x25f65e0, b"successfully sent evm kvs",
                [(0x2accee0, 0x2acea76, 0x2aceab5), (0x2ad0db0, 0x2ad2a7f, 0x2ad2abb)]),
    0x2d4de70: ("abci_state", 0x25ef140, b"successfully sent abci_state",
                [(0x2accee0, 0x2acefe5, 0x2acf032), (0x2ad0db0, 0x2ad2fb8, 0x2ad3005)]),
    0x2d4ebd0: ("no_quorum", 0x25ec3d0, b"closing gossip stream because no quorum yet",
                [(0x2ad0db0, 0x2ad1d1d, 0x2ad1d5a)]),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 — Gossip transfer and quorum event writers', '', 'Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'Reference 8310eb9258. Three empty-attribution FDEs from', 'RE-001-node115-fde-residual-ledger-s3. Foundation, following the', 'clocked writer allocation in RE-008-node115-clocked-consensus-records.', 'Only the writer wrappers are included. No gate request.', '', '## Observations', '', 'All addresses are ELF VAs in hex with exclusive ends. The callers are', 'the two listener bodies in RE-012-node115-gossip-stream-disconnect.', 'comparison.json records instructions from the literal load through the', 'call, the payload stores, target bytes, dynamic slots, raw differences', 'and calls from each JSON row.', '', '| Writer | Call sites | Label VA and byte count | JSON row |', '| --- | --- | --- | --- |', '| 2d4cea0..2d4d0aa | 2aceab5, 2ad2abb | 605768, 25 | 25f65e0 |', '| 2d4de70..2d4e07a | 2acf032, 2ad3005 | 605736, 28 | 25ef140 |', '| 2d4ebd0..2d4edda | 2ad1d5a | 6055cf, 43 | 25ec3d0 |', '', '0x2accee0 builds its records at rsp+0x2d0. 0x2ad0db0 uses rsp+0x2a0.', 'Both pass the address in RDX. The label slice occupies the first 16', 'bytes and the next store is four bytes. All three rows call 0x26a71c0', 'after 0x2506050 and 0x25bf330. The distinct tail stores and row calls', 'constrain which event each wrapper handles.', '', '* "successfully sent evm kvs" stores a double at +24. Its row calls', '  the f64 writer at 0x2774670.', '* "successfully sent abci_state" also stores a byte at +20. Its row', '  loads true and false at 0x459fd8 and 0x5f144d and calls 0x2774670.', '* "closing gossip stream because no quorum yet" stores a word from', '  RAX at +24. Its row calls the decimal encoder at 0x25fba40.', '', 'Each row calls the timed append at 0x14c37f0. See RE-008-node115-error-ip', 'for the Ip key and IPv4 serializer behind 0x26a71c0. This evidence supports', 'an IP, a flag in the second record and a numeric tail. Its precise units', 'and original source types are unresolved.', '', '## Comparison and controls', '', 'The MIT probe appends extra.rs to the RE-008 clocked record harness.', 'Its inferred model takes one UTC sample, rotates the line writer, passes', 'the timestamp and owned 32-byte payload, conditionally flushes and returns', 'the sample. All three complete STT_FUNCs have identical unlinked code and', 'distinct row symbols. Each earns one comparison at a separate FDE. No', 'extra credit for alternative builds, the producers or the row helpers.', '', 'Two builds agree. Each writer matches 479/522 bytes raw and 478/478', 'outside eleven four-byte PLT32 or GOTPCREL fields with addend -4. None', 'is raw-equal. bodies.bin contains unplaced object bytes. The verifier', 'checks the roles, RIP operands, relative slots and _Unwind_Resume PLT,', 'then checks all bytes with the listed destinations. Changing the row to', 'either sibling passes masking and fails the destination check. A bit flip', 'at every byte, truncation and extension fail. Borrowing the payload gives', '516 bytes. CIE checks omit the personality displacement. The FDE check', 'compares range, augmentation length and instructions without trailing', 'zero padding, excluding links, PC and LSDA pointer. LSDA bytes agree', 'over the compiler lengths. offline.log retains both comparisons.', '', '## Reproduce', '', 'From repository root on Linux x86-64, rustc 1.95.0 (59807616e), LLVM', '22.1.2, Python 3.12, Capstone 5 and pyelftools. The build reuses the', 'pinned RE-008 build commands, replacing its scratch path and running', "this packet's verifier separately. Release ThinLTO, PIE, checked overflow,", 'eight final units and inline threshold 225. No captured code runs.', '', '    set -eo pipefail', '    p=research/work-items/RE-001-node115-residual-gossip-writers', '    (cd "$p" && sha256sum -c MANIFEST.sha256)', '    bash "$p/build.sh" work/gossip-clock', '    python3 "$p/check.py" work/gossip-clock | diff -u "$p/offline.log" -', '    python3 tools/byte_window_overlaps.py', '    make verify catalogue-check', '', 'Append --register to the check.py command before make catalogue for', 'initial registration.', '', '## Remaining gaps', '', 'The probe JSON rows measure 1280 vs 1037, 1472 vs 1237 and 1170 vs', '1149 bytes. No transitive call, vtable, data, whole-ELF or runtime', 'claim. Next isolate the out-of-line f64 writer at 0x2774670 and the', 'NodeIp serialization boundary before comparing the row functions.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['40458b3667b53dab464d50f20d5af4e7374d57adff6a046b09c1febae222ea2d  README.md', 'c3ec95bcad3469e09cdaee17531192f1d623479fe058f3361d751b7b73de155c  build.sh', '897d1547f39a15e76149ba3c56065947af76c59cc52cce5c03cbde26613ceaec  extra.rs', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '8bd829ef0e99b59dcf82670bab8de640ef8b18c9fa6b03f54800c04c0eeeae55  bodies.bin', '77c4e478ed9a444ffd791ac1ae16a5a8d7ccd3b95a0c919fc1f2d382ccf59902  comparison.json', '98a88eae18bddba1478933a1ba3370d1772850c721220296bf37fd0d0d6fcd74  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def check(folder):
    data = Path("artifacts/node/115/hl-node").read_bytes()
    assert cert.sha(data) == cert.SHA
    print("Linux x86-64 #115", cert.SHA)
    elf = ELFFile(io.BytesIO(data))
    idx = {r["start"]: r for r in cert.fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    def decode(a):
        end = idx[a]["end"]
        assert text["sh_addr"] <= a < end <= text["sh_addr"]+text["sh_size"]
        ins = {i.address: i for i in MD.disasm(read(a, end-a), a)}
        assert sum(i.size for i in ins.values()) == end-a
        return ins

    dyn = {a: v for a, info, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if info == 8}
    assert event.SLOTS.items() <= dyn.items()
    stub = read(cert.RESUME, 6)
    plt = elf.get_section_by_name(".rela.plt")
    imp, = [r for r in plt.iter_relocations() if r["r_offset"] == cert.destination(stub, cert.RESUME, 2)]
    assert stub[:2] == b"\xff\x25" and imp["r_info_type"] == 7
    assert elf.get_section(plt["sh_link"]).get_symbol(imp["r_info_sym"]).name == "_Unwind_Resume"
    ledger = ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv"
    with ledger.open() as f:
        scope = {r[0]: r for r in csv.reader(f, delimiter="\t") if not r[-1]}

    def compare(sub):
        funcs = row.functions(folder/sub)
        records, blob, puts = [], b"", set()
        for a, (name, put, key, sites) in ROWS.items():
            callers = []
            for start, pc, call in sites:
                ops = decode(start)
                va = pc+7+ops[pc].disp
                assert ops[pc].mnemonic == "lea" and "rip" in ops[pc].op_str and read(va, len(key)) == key
                store = ops[pc+7]
                args = [i for site, i in ops.items() if pc < site < call]
                assert store.op_str.endswith(", "+ops[pc].op_str.split(",")[0])
                assert args[1].operands[1].imm == len(key)
                base = store.operands[0].mem.disp
                layout = [(i.operands[0].mem.disp-base, i.operands[0].size) for i in args
                          if i.mnemonic in ("mov", "movsd") and i.operands[0].type == capstone.CS_OP_MEM]
                assert layout == [(0, 8), (8, 8), (16, 4)]+([(20, 1)] if name == "abci_state" else [])+[(24, 8)]
                assert args[-2].op_str == f"rdx, [rsp + {base:#x}]"
                assert ops[call].mnemonic == "call" and ops[call].op_str == hex(a)
                callers.append(dict(parent=start, end=idx[start]["end"], label=key.decode(), address=va,
                                    site=pc, call=call, layout=layout, raw=read(pc, call+5-pc).hex()))
            child = decode(put)
            calls = [i.operands[0].imm for i in child.values()
                     if i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_IMM]
            assert calls[:3] == [0x2506050, 0x25bf330, 0x26a71c0] and 0x14c37f0 in calls
            assert (0x2774670 in calls) == (name != "no_quorum")
            assert (0x25fba40 in calls) == (name == "no_quorum")
            literals = [i.address+i.size+i.disp for i in child.values() if i.mnemonic == "lea" and "rip" in i.op_str]
            if name == "abci_state":
                assert literals == [0x459fd8, 0x5f144d]
                assert read(literals[0], 4) == b"true" and read(literals[1], 5) == b"false"
            obj, section = funcs[name]
            b = section.data()
            assert len(b) == 522 and idx[a]["end"] == a+522 and int(scope[hex(a)][1], 16) == a+522
            raw = read(a, len(b))
            placed = bytearray(b)
            fields = [i.address+i.size-4-a for i in decode(a).values() if i.mnemonic == "call" or "rip" in i.op_str]
            roles = list(event.EDGES.values())[:10]+[(cert.RESUME, "_Unwind_Resume")]
            roles[4] = (0x2df6940, roles[4][1])
            roles[5] = (put, roles[5][1])
            refs = []
            for off, (dest, stem), (rel, sym) in zip(fields, roles, cert.relocations(obj, section), strict=True):
                k = 9 if dest in event.SLOTS else 4
                assert stem in sym and rel["r_info_type"] == k and rel["r_addend"] == -4
                assert off == rel["r_offset"] and b[off:off+4] == bytes(4)
                assert cert.destination(raw, a, off) == dest
                struct.pack_into("<i", placed, off, dest-a-off-4)
                refs.append(dict(offset=off, width=4, kind=k, addend=-4, symbol=sym, dest=dest))
            assert placed == raw and placed != raw[:-1] and placed != raw+b"\0"
            stats = cert.byte_progress.compare(b, raw, refs)
            assert stats["relocation_qualified"]
            for j in range(len(raw)):
                bad = bytearray(raw)
                bad[j] ^= 1
                assert bad != placed
            for _, other, _, _ in ROWS.values():
                if other != put:
                    bad = bytearray(raw)
                    off = refs[5]["offset"]
                    struct.pack_into("<i", bad, off, other-a-off-4)
                    assert cert.byte_progress.compare(b, bad, refs)["relocation_qualified"] and bad != placed
            cert.verify_frame(a, cert.frame_records(obj, name), read, idx[a])
            put_name = refs[5]["symbol"].removeprefix(".text.")
            puts.add(put_name)
            model = funcs[put_name][1].data()
            target = read(put, idx[put]["end"]-put)
            print(hex(a), name, stats["raw_equal_bytes"], "raw,", stats["equal_non_relocation_bytes"],
                  "stable, put", hex(put), len(model), "vs", len(target))
            records.append(dict(start=a, end=a+len(b), fde=idx[a], callers=callers, symbol=name,
                                source_offset=len(blob), source_body_sha256=cert.sha(b),
                                target_body_sha256=cert.sha(raw), target_hex=raw.hex(), comparison=stats,
                                relocations=refs, put=dict(start=put, calls=calls, literals=literals,
                                target_length=len(target), source_length=len(model),
                                target_sha256=cert.sha(target), source_sha256=cert.sha(model))))
            blob += b
        assert len(puts) == 3
        return blob, dict(target_sha256=cert.SHA, slots=event.SLOTS, records=records)

    blob, doc = compare("first")
    assert (blob, doc) == compare("second")
    control = row.functions(folder/"control")
    for name, *_ in ROWS.values():
        assert control[name][1].data_size == 516
    print("Two builds agree. Three borrowed controls 516 B. Six row swaps rejected.")
    return blob, doc


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__ and sys.argv[2:] in ([], ["--write"], ["--register"])
    blob, doc = check(Path(sys.argv[1]))
    path = HERE/"comparison.json"
    files = {path: (json.dumps(doc, indent=2)+"\n").encode(), HERE/"bodies.bin": blob}
    for p, b in files.items():
        if sys.argv[2:]:
            p.write_bytes(b)
        assert p.read_bytes() == b
        print(cert.sha(b), p.name)
    if sys.argv[2:] == ["--register"]:
        assert HERE.parent == ITEMS
        existing = windows()["windows"]
        delta = []
        for i, r in enumerate(doc["records"]):
            a = r["start"]
            key = f"node115-residual-gossip-writers-{a:x}"
            for w in existing:
                if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > a:
                    assert w["id"] == key
            delta.append(dict(id=key, target="node115", component="foundation", start=a, end=r["end"],
                              label=f"Clocked gossip writer for {ROWS[a][2].decode()} ({a:#x})",
                              source_kind="Rust 1.95.0 ThinLTO clocked writer over owned event payload",
                              evidence=str(path), boundary_basis="Full FDE, caller label, STT_FUNC, CFI and LSDA",
                              source=dict(path=str(HERE/"bodies.bin"), encoding="binary", offset=r["source_offset"],
                                          length=522, body_sha256=r["source_body_sha256"]),
                              target_body_sha256=r["target_body_sha256"],
                              relocations=dict(path=str(path), pointer=["records", i, "relocations"])))
        upsert_windows(delta, shard="research/byte-windows/fp-foundation.json",
                       evidence={str(p): cert.sha(b) for p, b in files.items()})
