"""RE-001 static transaction and pool RPC comparison for #115."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE.parent / "RE-001-node115-genesis-account-cleanup"))
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "rpc.bin", HERE / "records.json"
POOL, TX, BOX, DROP = 0x5bdcfc0, 0x5bdd2f0, 0x5bdd670, 0x5bdda30
JUMP, WRITE, PANIC, DEBUG, SITE = 0x941bcc, 0x64bef98, 0x941cc0, 0x64befe0, 0x64befc8
FREE, UNWRAP, CLEAN, RESUME = 0x64df4a0, 0x64df6a0, 0x64df4c0, 0x63f0a50
RPC, INNER, POOL_FMT, TX_FMT, REVERT_FMT = 0x5bda990, 0x64ec278, 0x64ec260, 0x64ec258, 0x64ec268
GOT = {FREE: ("_rjem_sdallocx", 0x635de30), UNWRAP: ("unwrap_failed", 0x1680c30),
       CLEAN: ("panic_in_cleanup", 0x1680cab), INNER: ("tx_convert", TX),
       POOL_FMT: ("pool_display", 0x5bd8670), TX_FMT: ("tx_display", 0x5bd8880),
       REVERT_FMT: ("revert_display", 0x5bd84e0)}
ERROR = [PANIC, DEBUG, SITE, UNWRAP]
DIRECT = {BOX: "drop_in_place$LT$alloc..boxed..Box", DROP: "drop_in_place$LT$refine..Tx",
          RESUME: "_Unwind_Resume", RPC: "rpc_err"}
CASES = {
    POOL: ("pool", 0x5bdd2e4, 0x3fcde8, 68,
           [JUMP, WRITE, POOL_FMT, INNER, WRITE, FREE, WRITE, POOL_FMT] + ERROR*3 +
           [FREE, BOX, CLEAN, FREE, RESUME]),
    TX: ("convert", 0x5bdd670, 0x3fce2c, 76,
         [FREE, WRITE, REVERT_FMT, RPC, WRITE, TX_FMT, DROP] + ERROR*2 +
         [FREE, BOX, FREE, DROP, FREE, DROP, RESUME, CLEAN]),
    BOX: (DIRECT[BOX], 0x5bdd6f2, 0x3fce78, 12, [FREE, FREE, RESUME]),
    DROP: (DIRECT[DROP], 0x5bddb12, 0x3fceb0, 20, [FREE, FREE, FREE, RESUME]),
}
LABELS = {POOL: "reth-style pool error to RPC error", TX: "reth-style transaction error to RPC error"}


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}
    print("Linux AMD64 node #115", prior.SHA)
    for start, end, site, slot, dest in [(0x5bdbf30, POOL-1, 0x5bdc462, 0x64ec270, POOL),
                                        (0x5bdbf30, POOL-1, 0x5bdc5c1, INNER, TX),
                                        (POOL, 0x5bdd2e4, 0x5bdd0b8, INNER, TX)]:
        if not (fdes[start]["end"] == end):
            raise AssertionError()
        insn, = [i for i in prior.insns(read(start, end-start), start) if i.address == site]
        if not (insn.mnemonic == "call" and read(site, 2) == b"\xff\x15"):
            raise AssertionError()
        if not (site + 6 + struct.unpack("<i", read(site+2, 4))[0] == slot and links[slot] == dest):
            raise AssertionError()
        print("caller", hex(site), read(site, 6).hex(), hex(slot), hex(dest))
    with (HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16)
                  for r in csv.DictReader(f, delimiter="\t") if not r["same_neighbour_attribution_inference"]}
    if not (all(ledger[a] == CASES[a][1] for a in LABELS)):
        raise AssertionError()
    for tag, arm, literal, msg in [(1, 0x5bd8b36, 0x941466, b"nonce too high"),
                                  (10, 0x5bd8d13, 0x9414e4, b"gas limit too high")]:
        if not (0x940f44 + struct.unpack("<i", read(0x940f44 + 4*tag, 4))[0] == arm):
            raise AssertionError()
        if not (0x5bd8880 <= arm < fdes[0x5bd8880]["end"]):
            raise AssertionError()
        if not (read(arm+11, 3) == bytes.fromhex("488d35")):
            raise AssertionError()
        if not (arm+18 + struct.unpack("<i", read(arm+14, 4))[0] == literal):
            raise AssertionError()
        if not (read(arm+18, 5) == struct.pack("<BI", 0xba, len(msg))):
            raise AssertionError()
        if not (read(literal, len(msg)) == msg):
            raise AssertionError()
    if not (read(0x43804f, 43) == b"z_forks/reth-rpc-server-types/src/result.rs"):
        raise AssertionError()
    if not (links[0x64bee70] == 0x43804f and read(0x5bdaa39, 3) == b"\x4c\x8d\x05"):
        raise AssertionError()
    if not (0x5bdaa40 + struct.unpack("<i", read(0x5bdaa3c, 4))[0] == 0x64bee70):
        raise AssertionError()
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    objs = [ELFFile(io.BytesIO(path.read_bytes())) for path in
            (out / "obj").glob("refine.refine.*.rcgu.o")]
    obj, = [o for o in objs if o.get_section_by_name(".text.convert")]
    syms = obj.get_section_by_name(".symtab")
    rows, data, blob = [], {}, b""
    for a, (hint, end, lsda, size, destinations) in CASES.items():
        if not (fdes[a]["end"] == end and fdes[a]["lsda"] == lsda):
            raise AssertionError()
        sym, = [s for s in syms.iter_symbols() if s["st_size"] and
                (s.name == hint if a in LABELS else hint in s.name)]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (sym["st_value"] == 0 and sym["st_size"] == len(raw) == end-a):
            raise AssertionError()
        table = obj.get_section_by_name(".gcc_except_table." + sym.name).data()
        if not (len(table) == size):
            raise AssertionError()
        rels = obj.get_section_by_name(".rela" + sec.name)
        fields = []
        for r, dest in zip(rels.iter_relocations(), destinations, strict=True):
            symbol = syms.get_symbol(r["r_info_sym"])
            name = symbol.name or obj.get_section(symbol["st_shndx"]).name
            k = r["r_info_type"]
            if not (r["r_addend"] == -4):
                raise AssertionError()
            field = dict(offset=r["r_offset"], width=4, kind=k, addend=-4, symbol=name, destination=dest)
            if dest in GOT:
                expected, target = GOT[dest]
                if not (k == 9 and expected in name and links[dest] == target):
                    raise AssertionError()
                field["relative_addend"] = target
            elif dest in DIRECT:
                if not (k == 4 and DIRECT[dest] in name):
                    raise AssertionError()
            else:
                if not (k == 2 and symbol["st_value"] == 0):
                    raise AssertionError()
                if dest == JUMP:
                    if not (name == ".rodata.pool"):
                        raise AssertionError()
                else:
                    literal = obj.get_section(symbol["st_shndx"]).data()
                    if not (len(literal) == {WRITE: 48, PANIC: 55, SITE: 24, DEBUG: 32}[dest]):
                        raise AssertionError()
                    if not (read(dest, len(literal)) == literal):
                        raise AssertionError()
                    data[hex(dest)] = literal.hex()
            fields.append(field)
        native, exception = read(a, end-a), read(lsda, size)
        metrics = check(a, raw, fields, table, native, exception)
        print(hex(a), hex(end), sha(raw), metrics, "LSDA", size)
        for off, why in [(0, "instruction"), (None, "extent"), (-1, "exception table")]+[
                (r["offset"], "destination") for r in fields]:
            bad, bad_table = bytearray(native), bytearray(exception)
            if off is None:
                bad.pop()
            elif off == -1:
                bad_table[4] ^= 1
            else:
                bad[off] ^= 1
            try:
                check(a, raw, fields, table, bad, bad_table)
            except AssertionError as e:
                if not (str(e) == why):
                    raise AssertionError()
            else:
                raise AssertionError("accepted corruption")
        print("rejected opcode, truncation, LSDA and", len(fields), "displacements")
        rows.append(dict(start=a, end=end, fde=fdes[a]["fde"], source_offset=len(blob),
                         symbol=sym.name, target_body_sha256=sha(native), source_body_sha256=sha(raw),
                         comparison=metrics, relocations=fields, lsda_va=lsda, lsda=table.hex()))
        blob += raw
    entries = []
    jumps = read(JUMP, 56)
    if not (obj.get_section_by_name(".rodata.pool").data_size == 56):
        raise AssertionError()
    for i, r in enumerate(obj.get_section_by_name(".rela.rodata.pool").iter_relocations()):
        branch = syms.get_symbol(r["r_info_sym"])
        if not (obj.get_section(branch["st_shndx"]).name == ".text.pool" and not branch["st_value"]):
            raise AssertionError()
        if not (r["r_info_type"] == 2 and r["r_offset"] == 4*i):
            raise AssertionError()
        entries.append(POOL + r["r_addend"] - 4*i)
    if not (len(entries) == 14 and all(POOL <= x < CASES[POOL][1] for x in entries)):
        raise AssertionError()

    def dispatch(b):
        return [JUMP+d for d in struct.unpack("<14i", b)] == entries

    if not (dispatch(jumps)):
        raise AssertionError()
    for i in range(14):
        bad = bytearray(jumps)
        bad[4*i] ^= 1
        if not (not dispatch(bad)):
            raise AssertionError()
    print("dispatch", [hex(x) for x in entries], "14 mutations rejected")
    pointers = {hex(s): links[s] for s in [WRITE, WRITE+24, WRITE+32, WRITE+40, DEBUG+24, SITE]}
    if not (list(pointers.values()) == [0x5bdd830, 0x5bdbd40, 0x5bdbc30, 0x5bd9980, 0x5bdbc10, 0x4313e9]):
        raise AssertionError()
    if not (read(links[SITE], 75).endswith(b"alloc/src/string.rs")):
        raise AssertionError()
    return blob, dict(target_sha256=prior.SHA, records=rows[:2], existing_helpers=rows[2:],
                      raw_data=data, relative_addends=pointers, pool_jump_targets=entries)


def main():
    mode, out = sys.argv[1:]
    if not (mode in ("--record", "--register", "--check")):
        raise AssertionError()
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    if not (BIN.read_bytes() == raw and DOC.read_bytes() == record):
        raise AssertionError()
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    windows = []
    for i, row in enumerate(doc["records"]):
        a, end = row["start"], row["end"]
        w = dict(id=f"node115-reth-rpc-errors-{a:x}", component="foundation", target="node115",
                 dependency="vendored-crates", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO independent reth RPC layout models with bytes 1.11.1",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, GOT callers, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
