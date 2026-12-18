"""Rebuild thirteen staking writers. No target execution or address placement."""
import argparse
import io
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLS = {"map": 0x3D4F6D0, "array": 0x3D50270, "key": 0x41C6110,
         "uint": 0x3D517E0, "newtype": 0x41A0380,
         "users": 0x4146330, "states": 0x4166910, "epochs": 0x4186480,
         "votes": 0x4142870, "factor": 0x4199450,
         "stakes": 0x4169680, "hv_writer": 0x41730D0, "owned_uint": 0x3D51450,
         "owned_stakes": 0x4139180, "owned_hv": 0x41516C0, "owned_votes": 0x41356A0,
         "owned_newtype": 0x419A5C0, "owned_epochs": 0x41487D0,
         "finish_grow": 0x43BD550, "do_reserve_and_handle": 0x43BD910}
KEYS = {"c": 0x7C8A32, "m": 0x7C8A30, "e": 0x7C8770, "t": 0x7C842E, "Time": 0x459F78, "w": 0x7C94F0,
        "user_to_delegations": 0x7C94F1, "validator_to_state": 0x7C9504,
        "total_delegated": 0x7C94C4, "delegator_to_epoch_delegation": 0x7C94D3,
        "vas": 0x7C9516, "qsf": 0x7C9519,
        "max_n_validators": 0x4533D0, "validator_to_stake": 0x7C951C, "hv": 0x7C952E}
WINDOWS = {
    "stake": (0x4226090, 0x42261A4, ["map", "array", "e", "key", "uint", "t", "key", "uint"]),
    "timed": (0x4223340, 0x422348C, ["map", "array", "t", "key", "Time", "newtype", "w", "key", "uint"]),
    "delegations": (0x4223490, 0x4223727,
                    ["map", "array", "user_to_delegations", "key", "users",
                     "validator_to_state", "key", "states"]),
    "state": (0x4223A00, 0x4223C07,
              ["map", "array", "total_delegated", "key", "uint",
               "delegator_to_epoch_delegation", "key", "epochs"]),
    "vote_stakes": (0x42242B0, 0x42244C7,
                    ["map", "array", "vas", "key", "votes", "qsf", "key", "factor"]),
    "validator_stakes": (0x42261B0, 0x42264D0,
                         ["map", "array", "max_n_validators", "key", "uint",
                          "validator_to_stake", "key", "stakes", "hv", "key", "hv_writer",
                          "finish_grow", "do_reserve_and_handle"]),
    "owned": (0x4225EC0, 0x422608E, ["owned_uint"] * 2 + ["do_reserve_and_handle"] * 5),
    "owned_parent": (0x42264D0, 0x4226877,
                     ["max_n_validators", "owned_uint", "validator_to_stake", "owned_stakes",
                      "owned_hv"] + ["do_reserve_and_handle"] * 8),
    "owned_vote": (0x42244D0, 0x42247D1, ["owned_votes"] + ["do_reserve_and_handle"] * 7),
    "epoch": (0x42227F0, 0x4222949,
              ["map", "array", "c", "key", "uint", "m", "key", "uint", "e", "key", "uint"]),
    "owned_epoch": (0x4222C00, 0x4222E71, ["owned_uint"] * 3 + ["do_reserve_and_handle"] * 7),
    "owned_timed": (0x4222E80, 0x422307B,
                    ["Time", "owned_newtype", "owned_uint"] + ["do_reserve_and_handle"] * 5),
    "owned_state": (0x4223C10, 0x4223EE1,
                    ["owned_uint", "delegator_to_epoch_delegation",
                     "delegator_to_epoch_delegation", "owned_epochs"] + ["do_reserve_and_handle"] * 5),
}
CARGO = ["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
         "--config", f'source.vendored.directory="{ROOT}/src/node-runtime/vendor"']


def extract(archive, function):
    # Read unlinked ELF members, including anonymous section symbols for keys.
    found = []
    for name in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if not name.endswith(".o"):
            continue
        obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", archive, name])))
        code = obj.get_section_by_name(".text." + function)
        if code is None:
            continue
        symbols = obj.get_section_by_name(".symtab")
        fn, = symbols.get_symbol_by_name(function)
        require(fn["st_info"]["type"] == "STT_FUNC" and fn["st_value"] == 0
                and fn["st_size"] == len(code.data())
                and obj.get_section(fn["st_shndx"]).name == code.name, "symbol extent")
        rows = []
        for rel in obj.get_section_by_name(".rela.text." + function).iter_relocations():
            sym = symbols.get_symbol(rel["r_info_sym"])
            row = dict(offset=rel["r_offset"], kind=rel["r_info_type"], width=4,
                       addend=rel["r_addend"], symbol=sym.name)
            if row["kind"] == 2:
                section = obj.get_section(sym["st_shndx"])
                require(section.name.startswith(".rodata"), "literal")
                pos = sym["st_value"]
                size = sym["st_size"] or section.data_size
                require(pos + size <= section.data_size, "literal extent")
                row.update(symbol=sym.name or section.name,
                           literal=section.data()[pos:pos+size].decode("ascii"))
            rows.append(row)
        found.append((code.data(), rows))
    result, = found
    return result


def build(path, source):
    path.mkdir(exist_ok=True)
    for name in ["Cargo.toml", "Cargo.lock"]:
        shutil.copyfile(HERE / name, path / name)
    (path / "probe.rs").write_text(source)
    subprocess.run([*CARGO, "build", "--release", "--offline", "--locked", "--quiet",
                    "--target-dir", path / "target"], cwd=path, check=True)
    return {fn: extract(path / "target/release/libstake_writer.rlib", fn) for fn in WINDOWS}


def check(fn, body, rows, target, read, bounds):
    start, end, order = WINDOWS[fn]
    require(bounds[start] == end and len(body) == end-start, "FDE")
    stats = compare(body, target, rows)
    require(stats["relocation_qualified"], "instruction mismatch")
    bindings = {}
    for index, (role, row) in enumerate(zip(order, rows, strict=True)):
        off = row["offset"]
        # Two overlapping movups loads copy one 29-byte key at offsets 13 and 0.
        interior = 13 if fn == "owned_state" and index == 1 else 0
        require(row["addend"] == interior - 4 and row["width"] == 4 and body[off:off+4] == bytes(4),
                "not an unplaced rel32")
        dest = start + off - row["addend"] + struct.unpack_from("<i", target, off)[0]
        if role in CALLS:
            if role in ("finish_grow", "do_reserve_and_handle"):
                prefix = r"_ZN5alloc7raw_vec20RawVecInner\$LT\$A\$GT\$"
                if role == "do_reserve_and_handle":
                    prefix += "7reserve"
            elif role in ("owned_stakes", "owned_hv"):
                prefix = r"_ZN12stake_writer12owned_codecs"
            elif role == "owned_votes":
                prefix = r"_ZN12stake_writer11owned_votes"
            elif role in ("owned_newtype", "owned_epochs"):
                prefix = r"_ZN12stake_writer12owned_nested"
            elif role == "owned_uint":
                prefix = r"_ZN12stake_writer10owned_wire"
            else:
                prefix = r"_ZN12stake_writer(?:4wire|6codecs)"
            name = "hv" if role == "hv_writer" else role.removeprefix("owned_")
            pattern = prefix + str(len(name)) + name + r"17h[0-9a-f]{16}E(?:\.llvm\.\d+)?"
            require(row["kind"] == 4 and body[off-1] == 0xe8 and dest == CALLS[role]
                    and dest in bounds and re.fullmatch(pattern, row["symbol"]), "call binding")
        else:
            lea = b"\x48\x8d\x15" if role == "Time" else b"\x48\x8d\x35"
            if fn in ("owned_parent", "owned_state"):
                lea = b"\x0f\x10\x05"  # movups xmm0, [rip + disp32]
            require(row["kind"] == 2 and body[off-3:off] == lea
                    and dest == KEYS[role] and row["literal"] == role
                    and read(dest, len(role)) == role.encode(), "key binding")
        require(bindings.setdefault(row["symbol"], dest) == dest, "split destination")
    require(len(bindings) == len(set(bindings.values())) == len(set(order)), "non-bijective bindings")
    return dict(comparison=stats, bindings=bindings, relocations=rows)


def reject(action, expected):
    try:
        action()
    except ValueError as exc:
        require(str(exc) == expected, str(exc))
    else:
        raise ValueError(f"control accepted: {expected}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact")
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    secs = [s for s in sections(image) if s["name"] in (".text", ".rodata")]

    def read(va, size):
        pos, = [s["offset"] + va - s["address"] for s in secs
                if s["address"] <= va and va + size <= s["address"] + s["size"]]
        return image[pos:pos+size]

    for owner, site, dest in [(0x4178060, 0x41782AE, 0x41C0090),
                              (0x41C0090, 0x41C01C8, 0x4222E80),
                              (0x4166910, 0x4166E0B, 0x4223C10),
                              (0x4223C10, 0x4223DF4, 0x41487D0),
                              (0x41487D0, 0x414894B, 0x41BD8B0),
                              (0x41487D0, 0x41489E5, 0x41BD8B0),
                              (0x4223A00, 0x4223BC9, 0x4186480),
                              (0x4186480, 0x4186838, 0x42227F0),
                              (0x4186480, 0x41866CE, 0x41BD8B0),
                              (0x41BD8B0, 0x41BD9E8, 0x4222C00),
                              (0x3690580, 0x3690753, 0x42244D0),
                              (0x4172540, 0x4172A4B, 0x42264D0),
                              (0x42264D0, 0x42266C0, 0x4139180),
                              (0x4139180, 0x41392FB, 0x41C0750),
                              (0x4139180, 0x4139395, 0x41C0750),
                              (0x41C0750, 0x41C0888, 0x4225EC0),
                              (0x420B5F0, 0x420B6D0, 0x42261B0),
                              (0x42261B0, 0x42263A3, 0x4169680),
                              (0x4169680, 0x4169A38, 0x4226090),
                              (0x4223490, 0x42235E8, 0x4146330),
                              (0x4146330, 0x4146A8B, 0x4178060),
                              (0x4178060, 0x4178418, 0x4223340),
                              (0x4223490, 0x42236ED, 0x4166910),
                              (0x4166910, 0x4166C82, 0x4223A00),
                              (0x36908D0, 0x3690A7D, 0x42242B0)]:
        call = read(site, 5)
        require(owner <= site < bounds[owner] and call[0] == 0xe8
                and site + 5 + struct.unpack_from("<i", call, 1)[0] == dest
                and dest in bounds, "caller")
    for site, key, label in [(0x42262B1, 0x7C951C, b"validator_to_stake"),
                             (0x422350C, 0x7C94F1, b"user_to_delegations"),
                             (0x3690A54, 0x79D335, b"sta")]:
        lea = read(site, 12)
        require(lea[:3] == b"\x48\x8d\x35" and site + 7 + struct.unpack_from("<i", lea, 3)[0] == key
                and lea[7:] == struct.pack("<BI", 0xba, len(label))
                and read(key, len(label)) == label, "parent field")
    source = (HERE / "probe.rs").read_text()
    raw, records = HERE / "body.bin", HERE / "records.json"
    print(HERE.name, SHA)

    def verify(fn, candidate):
        start, end, _ = WINDOWS[fn]
        return check(fn, *candidate, read(start, end-start), read, bounds)

    if args.rebuild or args.write:
        print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            a, b = Path(tmp) / "a", Path(tmp) / "b"
            found = build(a, source)
            require(found == build(b, source), "independent builds differ")
            for fn, old, new, reason in [
                ("epoch", 's.field("m"', 's.field("n"', "key binding"),
                ("stake", 's.field("t"', 's.field("x"', "key binding"),
                ("timed", 's.field("w"', 's.field("y"', "key binding"),
                ("timed", 'newtype(self, "Time"', 'newtype(self, "Tick"', "key binding"),
                ("delegations", '"validator_to_state"', '"validator_to_stake"', "key binding"),
                ("state", '"total_delegated"', '"total_delegator"', "key binding"),
                ("validator_stakes", '"max_n_validators"', '"max_n_validatorX"', "key binding"),
                ("validator_stakes", '"validator_to_stake"', '"validator_to_stakX"', "key binding"),
                ("validator_stakes", '"hv"', '"hx"', "key binding"),
                ("vote_stakes", '"qsf"', '"qfx"', "key binding"),
            ]:
                require(old in source, "mutation site")
                altered = build(b, source.replace(old, new, 1))[fn]
                require(altered[0] == found[fn][0], "literal control must preserve code")
                reject(lambda: verify(fn, altered), reason)
                print(fn, "rejected equal-code variant", old, "->", new, reason)
            for fn, old, new, reason in [
                ("owned_timed", '"Time"', '"Tick"', "key binding"),
                ("owned_timed", 's.field("w"', 's.field("v"', "instruction mismatch"),
                ("owned_state", '"total_delegated"', '"total_delegator"', "instruction mismatch"),
                ("owned_state", '"delegator_to_epoch_delegation"', '"delegator_to_epoch_delegatioX"', "key binding"),
                ("owned_epoch", 's.field("c"', 's.field("d"', "instruction mismatch"),
                ("owned", 's.field("t"', 's.field("z"', "instruction mismatch"),
                ("owned_vote", '"qsf"', '"qsz"', "instruction mismatch"),
                ("owned_parent", '"hv"', '"hx"', "instruction mismatch"),
                ("owned_parent", '"max_n_validators"', '"max_n_validatorX"', "key binding"),
                ("owned_parent", '"validator_to_stake"', '"Xalidator_to_stake"', "key binding"),
                ("owned_parent", '"validator_to_stake"', '"validator_to_stakX"', "instruction mismatch"),
            ]:
                altered = build(b, new.join(source.rsplit(old, 1)))[fn]
                if reason == "key binding":
                    require(altered[0] == found[fn][0], "literal control must preserve code")
                reject(lambda: verify(fn, altered), reason)
                print(fn, "rejected", old, "->", new, reason)
            altered = build(b, re.sub(r"w.start\([23]\)", "w.start(4)", source))
            for fn in WINDOWS:
                reject(lambda: verify(fn, altered[fn]), "instruction mismatch")
                print(fn, "rejected four-field header")
    else:
        stored = json.loads(records.read_text())["records"]
        data = raw.read_bytes()
        found = {r["name"]: (data[r["source_offset"]:r["source_offset"]+r["end"]-r["start"]],
                             r["relocations"]) for r in stored}

    bodies = bytearray()
    results, bindings = [], {}
    for fn, (start, end, _) in WINDOWS.items():
        body, rows = found[fn]
        result = verify(fn, found[fn])
        target = read(start, end-start)
        for row in rows:
            corrupt = bytearray(target)
            corrupt[row["offset"]] ^= 1
            reject(lambda: check(fn, body, rows, corrupt, read, bounds),
                   "key binding" if row["kind"] == 2 else "call binding")
        if fn == "owned_state":
            shifted = [dict(row) for row in rows]
            shifted[1]["addend"] = -4
            reject(lambda: verify(fn, (body, shifted)), "not an unplaced rel32")
            print(fn, "rejected shifted literal addend")
        wrong_code = bytes([body[0] ^ 1]) + body[1:]
        reject(lambda: verify(fn, (wrong_code, rows)), "instruction mismatch")
        swapped = [dict(row) for row in rows]
        first, other = list(dict.fromkeys(row["symbol"] for row in rows if row["kind"] == 4))[:2]
        for row in swapped:
            row["symbol"] = {first: other, other: first}.get(row["symbol"], row["symbol"])
        reject(lambda: verify(fn, (body, swapped)), "call binding")
        print(fn, hex(start), hex(end), "rejected opcode flip, swapped call symbols and",
              len(rows), "changed displacements")
        result.update(name=fn, start=start, end=end, target_sha256=digest(target),
                      source_offset=len(bodies), source_body_sha256=digest(body))
        for symbol, dest in result["bindings"].items():
            require(bindings.setdefault(symbol, dest) == dest, "cross-window split")
        results.append(result)
        bodies.extend(body)
        print(json.dumps(result["comparison"]))
    require(len(bindings) == len(set(bindings.values())) == len(KEYS) + len(CALLS), "cross-window alias")
    data = json.dumps(dict(node115_sha256=SHA, source_sha256=digest(source.encode()),
                           records=results), indent=2) + "\n"
    if args.write:
        raw.write_bytes(bodies)
        records.write_text(data)
    require(raw.read_bytes() == bodies and records.read_text() == data, "packet drift")
    print("verified", len(bindings), "distinct destinations")


if __name__ == "__main__":
    main()
