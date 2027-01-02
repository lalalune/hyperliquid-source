"""Resolve the #115 shared chain spec destructor and both unwind helpers."""
import io
import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE.parent / "RE-001-node115-genesis-account-cleanup"))
from rebuild import (prior, sha, fde_extents, check, load, upsert_windows, summarize,
                     compile_objects, compare, RESUME, PANIC)

DATA, DOC = HERE / "spec.bin", HERE / "records.json"
FEES, FORKS, ARC = 0x5bd45f0, 0x5bd4660, 0x5bd46e0
FREE = 0x64df4a0
CASES = {
    FEES: (0x5bd4657, 0x3fca18, 12, "spec..Fees", "drop_in_place of fee parameter enum",
           [0x5bcf7d0, FREE, FREE, RESUME]),
    FORKS: (0x5bd46d4, 0x3fca24, 28, "UnsafeCell", "drop_in_place of spec fork collections",
            [0x5bcf6e0, FREE, 0x5bd2f30, FREE, 0x5bd2f30, RESUME, PANIC]),
    ARC: (0x5bd4a03, 0x3fca40, 100, "drop_slow", "Arc::drop_slow of chain specification",
          [0x5bd2e10, 0x5bd2290, FREE, 0x5bd2290, 0x5bd3290, 0x5bcf6e0, FREE,
           0x5bd2f30, 0x5bcf7d0, FREE, FREE, FREE, FREE, FREE, 0x5bd2f30, PANIC,
           0x5bd33b0, PANIC, 0x5bd3290, FORKS, FEES, FREE, FREE, RESUME, PANIC, PANIC]),
}


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    def body(a):
        return read(a, fdes[a]["end"]-a)

    got = {k: v for k, kind, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if kind == 8}
    if not ((got[0x64e6e78], got[FREE], got[PANIC]) == (ARC, 0x635de30, 0x1680cab)):
        raise AssertionError()
    plt = elf.get_section_by_name(".rela.plt")
    slot = prior.target(prior.insns(read(RESUME, 6), RESUME)[0])
    if not ([elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name
            for r in plt.iter_relocations() if r["r_offset"] == slot] == ["_Unwind_Resume"]):
        raise AssertionError()
    caller = {i.address: i for i in prior.insns(body(0x434daa0), 0x434daa0)}
    for site in (0x434dbdb, 0x434dc67):
        if not (caller[site-14].mnemonic == "lock dec" and caller[site-10].mnemonic == "jne"):
            raise AssertionError()
        if not (caller[site].mnemonic == "call" and prior.target(caller[site]) == 0x64e6e78):
            raise AssertionError()
    symbols = compile_objects(out, HERE / "spec.rs", ("serde_json", "bytes", "tikv_jemallocator"))
    selected = {}
    for a, (end, _, _, tag, _, _) in CASES.items():
        key, = [s for s in symbols if tag in s and len(symbols[s][0]) == end-a]
        selected[a] = key
    records, blob = [], bytearray()
    for a, (end, ptr, length, _, label, targets) in CASES.items():
        f = fdes[a]
        if not ((f["end"], f["lsda"], f["section"]) == (end, ptr, ".text")):
            raise AssertionError()
        key = selected[a]
        raw, fields, table = symbols[key]
        if not (len(table) == length):
            raise AssertionError()
        native, lsda = body(a), read(ptr, length)
        helpers = {}
        for r, dest in zip(fields, targets, strict=True):
            r["destination"] = dest
            if not (r["addend"] == -4 and r["kind"] == (9 if dest in (FREE, PANIC) else 4)):
                raise AssertionError()
            if not (raw[r["offset"]:r["offset"]+4] == bytes(4)):
                raise AssertionError()
            ref = r["symbol"].removeprefix(".text.")
            if dest in (FREE, RESUME, PANIC):
                if not ({FREE: "_rjem_sdallocx", RESUME: "_Unwind_Resume", PANIC: "panic_in_cleanup"}[dest] in ref):
                    raise AssertionError()
            elif dest in selected:
                if not (ref == selected[dest]):
                    raise AssertionError()
            else:
                other, mask, _ = symbols[ref]
                m = compare(other, body(dest), mask)
                if not (m["relocation_qualified"]):
                    raise AssertionError((hex(dest), ref))
                proof = dict(symbol=ref, source_sha256=sha(other), comparison=m, fields=mask)
                if not (helpers.setdefault(hex(dest), proof) == proof):
                    raise AssertionError()
        indirect = [i.address for i in prior.insns(native, a)
                    if i.mnemonic == "call" and "rax + 0x20" in i.op_str]
        if not (indirect == ([0x5bd47ce, 0x5bd47f9, 0x5bd4969, 0x5bd4994] if a == ARC else [])):
            raise AssertionError()
        m = check(a, raw, fields, table, native, lsda)
        print(hex(a), hex(end), sha(raw), m, "LSDA", hex(ptr), len(table))
        for off, reason in [(0, "instruction"), (fields[0]["offset"], "destination"),
                            (None, "extent"), (None, "exception table")]:
            bad, bad_lsda = bytearray(native), bytearray(lsda)
            if off is not None:
                bad[off] ^= 1
            elif reason == "extent":
                bad.pop()
            else:
                bad_lsda[4] ^= 1
            try:
                check(a, raw, fields, table, bad, bad_lsda)
            except AssertionError as e:
                if not (str(e) == reason):
                    raise AssertionError()
                print("rejected", reason, off)
            else:
                raise AssertionError("corruption accepted")
        records.append(dict(start=a, end=end, label=label, symbol=key, source_offset=len(blob),
                            target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=m,
                            relocations=fields, lsda_va=ptr, lsda=lsda.hex(), indirect_calls=indirect,
                            uncredited_helpers=helpers))
        blob.extend(raw)
    summary = summarize([r["comparison"] for r in records])
    print(prior.SHA, summary)
    return bytes(blob), dict(target_sha256=prior.SHA, records=records, summary=summary)


def main():
    action, directory = sys.argv[1:]
    if not (action in ("--record", "--register", "--check")):
        raise AssertionError()
    blob, doc = run(Path(directory))
    artifact = (json.dumps(doc, indent=2)+"\n").encode()
    if action == "--record":
        DATA.write_bytes(blob)
        DOC.write_bytes(artifact)
        return
    if not (DATA.read_bytes() == blob and DOC.read_bytes() == artifact):
        raise AssertionError()
    pins = {str(DATA): sha(blob), str(DOC): sha(artifact)}
    current = load()
    for i, r in enumerate(doc["records"]):
        a, end = r["start"], r["end"]
        label = r["label"]
        w = dict(id=f"node115-reth-spec-{a:x}", label=f"{label} (layout probe, 0x{a:x})",
                 component="foundation", dependency="rust-alloc" if a == ARC else "rust-core", target="node115", start=a, end=end,
                 target_body_sha256=r["target_body_sha256"], evidence=str(DOC),
                 source=dict(path=str(DATA), encoding="binary", offset=r["source_offset"], length=end-a,
                             body_sha256=r["source_body_sha256"]),
                 source_kind="Rust 1.95.0 shared chain spec layout probe",
                 boundary_basis="Complete #115 FDE, equal-size symbol and equal LSDA",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in current["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if action == "--register":
            if not (hits in ([], [w])):
                raise AssertionError(hits)
            upsert_windows([w], shard=f"research/byte-windows/dep-{w['dependency']}-02.json", evidence=pins)
        else:
            if not (hits == [w] and pins.items() <= current["evidence_sha256"].items()):
                raise AssertionError()


if __name__ == "__main__":
    main()
