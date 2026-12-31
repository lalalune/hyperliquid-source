"""RE-011 #3918. Alloy Signed::into_parts through the five OnceLock vtables. MIT."""
import argparse
import importlib.util
from io import BytesIO
import json
from pathlib import Path
import shutil
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
HARNESS = ITEMS / "RE-002-i3929-alloy-rlp-vendor-census/harness"
PAIR = ITEMS / "RE-011-evm-tx-wire-176a1f0"
spec = importlib.util.spec_from_file_location("wire_pair", PAIR / "census.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
tx = pair.tx
check = tx.check


def build(target):
    model = ROOT / "work/evm-signed-once-176d330"
    shutil.copytree(HARNESS, model, dirs_exist_ok=True)
    shutil.copy2(HERE / "probe.rs", model / "bin_alloy/src/main.rs")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-p", "hl_i3929_alloy_bin", "--release",
                    "--offline", "--locked", "-j5", "--target-dir", target, "--", "-Csave-temps"],
                   cwd=model, check=True)
    path, = (target / "release/deps").glob("hl_i3929_alloy_bin-*.hl_i3929_alloy_bin.*-cgu.0.rcgu.o")
    return path.read_bytes()


def tables(elf):
    result = {}
    for s in elf.iter_sections():
        if not s.name.startswith(".data.rel.ro.") or s.data() != struct.pack("<5Q", 0, 8, 8, 0, 0):
            continue
        rel = list(tx.relocations(elf, s.name))
        check([(o, k, a) for o, k, _, a in rel] == [(24, 1, 0), (32, 1, 0)], "vtable relocation")
        shim, body = [sec for _, _, sec, _ in rel]
        check("vtable.shim" in shim.name and "Once15call_once_force" in body.name, "vtable order")
        offset, = struct.unpack_from("<I", body.data(), 30)
        result[offset] = (s, shim, body)
    check(sorted(result) == [144, 160, 176, 192, 208], "signature offsets")
    return result


def verify(image, data):
    elf = tx.ELFFile(BytesIO(data))
    source = tables(elf)
    dyn = tx.ELFFile(BytesIO(image.data)).get_section_by_name(".rela.dyn")
    slots = {p: a for p, k, a in struct.iter_unpack("<QQq", dyn.data()) if k == 8}
    prior = json.loads((PAIR / "census.json").read_bytes())
    edges = pair.callbacks(image, prior["helpers"])
    check(prior["callbacks"] == edges, "changed edges")
    records, bodies, hashes = [], bytearray(), []
    for row in edges:
        offset = row["signature_offset"]
        table, shim, body = source[offset]
        check(table.data().hex() == row["raw"], "table data")
        row["object_table"] = table.name
        symbols = []
        for method, section in zip(row["methods"], [shim, body], strict=True):
            at = int(method["method"], 16)
            name = section.name.removeprefix(".text.")
            obj = tx.q.object_function(data, name)
            fde = image.extent(at)
            c = tx.q.compare(image, at, obj)
            check(not c["unmasked_unequal_offsets"] and c["masked_bytes"] == 12, "callback text")
            check(c["data_literals_checked"] == 1 and c["data_literals_unequal"] == 0, "Location data")
            rels = obj["relocations"]
            legacy = offset == 144
            check([r["kind"] for r in rels] == [9 if legacy else 4, 2, 9] and
                  all(r["width"] == 4 and r["addend"] == -4 for r in rels), "callback operands")
            first, loc, last = [r["object_symbol"] for r in rels]
            symbols.append(first)
            check("tx_hash_with_type" in first and "unwrap_failed" in last, "callback symbols")
            check(c["symbol_to_target"] == {first: ["0x64df970" if legacy else row["target"]],
                                           loc: ["0x6410860"], last: ["0x64df830"]}, "callback targets")
            (off, kind, file, add), = tx.relocations(elf, loc)
            filename = file.data()[add:add+int.from_bytes(bytes.fromhex(rels[1]["data"])[8:16], "little")]
            check((off, kind) == (0, 1) and filename.endswith(b"/library/std/src/sync/once.rs") and
                  image.read(slots[0x6410860], len(filename)) == filename, "Location filename")
            frame = tx.unwind(elf, name, image, fde)
            check(fde["lsda"] is None and bytes.fromhex(obj["hex"]) == section.data(), "section extent")
            records.append(dict(start=at, end=fde["end"], length=fde["end"]-at, symbol=name,
                                source_offset=len(bodies), source_body_sha256=c["built_sha256"],
                                dependency="rust-core" if section is shim else "rust-std",
                                label="Signed transaction Once callback " + ("shim" if section is shim else "closure"),
                                comparison=c, relocations=rels, unwind=frame))
            bodies.extend(section.data())
        check(symbols[0] == symbols[1], "hash symbol")
        if offset != 144:
            h = tx.q.object_function(data, symbols[0].removeprefix(".text."))
            at = int(row["target"], 16)
            end = image.extent(at)["end"]
            raw = bytes.fromhex(h["hex"])
            check(len(raw) != end - at, "revisit hash")
            tag, kind = {160: (1, "TxEip2930"), 176: (2, "TxEip1559"),
                         208: (3, "TxEip4844"), 192: (4, "TxEip7702")}[offset]
            prefix = image.read(at, 0x195)
            literal = bytes([0xc6, 0, tag])
            check(prefix.count(literal) == 1 and raw[:0x195].count(literal) == 1, "type byte store")
            length = h["relocations"][0]
            check(kind in length["object_symbol"] and "rlp_encoded_fields_length" in length["object_symbol"]
                  and length["offset"] == 33 and prefix[31:33] == b"\xff\x15", "length helper")
            slot = at + 37 + struct.unpack_from("<i", prefix, 33)[0]
            hashes.append(dict(start=at, target_length=end-at, object_length=len(raw),
                               type_byte=tag, target_store=hex(at+prefix.index(literal)),
                               object_store=raw.index(literal), length_operand=length,
                               length_slot=hex(slot), length_target=hex(slots[slot]),
                               target_sha256=tx.sha(image.read(at, end-at)), object_sha256=tx.sha(raw)))
    return dict(target_sha256=tx.v.TARGET_SHA, records=records, tables=edges, hash_misses=hashes,
                unwrap_failed=hex(slots[0x64DF830]), filename=filename.decode(),
                filename_va=hex(slots[0x6410860])), bytes(bodies)
def previous(image, bodies, rows):
    packet = ITEMS / "RE-002-i3929-harness-same-extent-census"
    blob = (packet / "bodies.bin").read_bytes()
    by_start = {r["start"]: r for r in json.loads((packet / "census.json").read_bytes())["records"]}
    for r in rows:
        at = r["start"]
        old = by_start[at]
        p = old["source_offset"]
        source = blob[p:p+old["source_body_len"]]
        check(tx.sha(source) == old["source_body_sha256"], "previous source")
        c = tx.q.compare(image, at, dict(hex=source.hex(), relocations=[
            dict(operand, object_symbol=str(i)) for i, operand in enumerate(old["relocations"])]))
        bad = c["unmasked_unequal_offsets"]
        check(bad == ([30] if at in (0x176CF10, 0x176D410) else []), "previous diff")
        check(c["target"]["sha256"] == old["target_body_sha256"] and
              c["raw_equal_bytes"] == old["raw_equal_bytes"], "previous target")
        r["previous"] = dict(id=old["id"], source_sha256=tx.sha(source), differences=bad)
        if bad:
            check(source[30] == 176 and bodies[r["source_offset"]+30] == 208, "4844 offset")
            print(old["id"], "prior difference at byte 30, 0xb0 to 0xd0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = tx.v.Image(tx.v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", tx.v.TARGET_SHA)
    result, bodies = verify(image, build(ROOT / "work/evm-once7-a"))
    check((result, bodies) == verify(image, build(ROOT / "work/evm-once7-b")), "rebuild drift")
    print("Two builds, identical text, operands, tables, frames and misses")
    previous(image, bodies, result["records"])
    for r in result["records"]:
        c = r["comparison"]
        print(hex(r["start"]), c["raw_equal_bytes"], "/", r["length"], "raw equal, masked",
              c["masked_bytes"], "unmasked differences", c["unmasked_unequal_offsets"])
    for h in result["hash_misses"]:
        print("unmatched", hex(h["start"]), h["object_length"], "vs", h["target_length"],
              "tag", h["type_byte"], "at", h["target_store"], "length helper", h["length_target"])
    print(result["filename_va"], result["filename"], "unwrap_failed", result["unwrap_failed"])
    for i in [0, 3]:
        row = result["records"][i]
        off = row["source_offset"]
        tx.controls(image, row, bodies[off:off+row["length"]])
    a, b = result["records"][2:5:2]
    off = a["source_offset"]
    wrong = tx.q.compare(image, b["start"], dict(hex=bodies[off:off+a["length"]].hex(),
                                                 relocations=a["relocations"]))
    check(wrong["unmasked_unequal_offsets"] == [30], "cross-type control")
    print("reject 2930 for 1559, signature offset differs at byte 30")
    for name, data in [("bodies.bin", bodies), ("census.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name + " drift")
        print(name, tx.sha(data))
