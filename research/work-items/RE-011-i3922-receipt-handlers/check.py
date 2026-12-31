#!/usr/bin/env python3
"""RE-011 #3922. Compare two independent Rust receipt handler polls with Linux x86-64 node #115."""

import argparse
import copy
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import build

HERE = Path(__file__).resolve().parent
ROOT = build.ROOT
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u
from byte_progress import compare

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BATCHES = [HERE.parent / f"RE-011-node115-evm-rpc-identity-batch-{i}/bodies.bin" for i in (16, 17)]
BLOCK, TX = 0x2A238E0, 0x2A26D40
# Method, Rust function, end, registered request poll, handler LEA, vtable, drop, jump table.
POLLS = {
    BLOCK: (
        "eth_getBlockReceipts",
        "block_handler",
        0x2A2487F,
        0x2D0D290,
        0x2D0D7CE,
        0x6445638,
        0x29EB2F0,
        0x601494,
    ),
    TX: (
        "eth_getTransactionReceipt",
        "tx_handler",
        0x2A28300,
        0x2D09990,
        0x2D09C8A,
        0x64456E0,
        0x29EB610,
        0x6014FC,
    ),
}
STORE = "evm_rpc/src/evm_store.rs"
SERVER = "evm_rpc/src/evm_rpc.rs"
LOCATIONS = {
    0x6444F20: [STORE, 406, 45],
    0x642DC48: [STORE, 452, 61],
    0x6445658: [SERVER, 367, 111],
    0x6445700: [SERVER, 362, 104],
    0x6444F80: [STORE, 356, 109],
    0x6444FC8: [STORE, 369, 66],
    0x6444FE0: [STORE, 368, 98],
}
# Separate the three Vec::drop monomorphizations by their rustc symbol suffixes.
DIRECT = {
    0x2A06530: "Server7acquire",
    0x2A06710: "receipt6latest",
    0x2698B20: "Table12block_height",
    0x2A0BF50: "Store8block_at",
    0x29E6C90: "drop_in_place$LT$receipt..fetch..",
    0x2327E80: "4drop17h6d6fe46930e15e99E",
    0x24812E0: "btree..map..IntoIter",
    0x24AF750: "receipt..T38",
    0x231D650: "in_place_collect18from_iter_in_place",
    0x2784A20: "adapters11try_process",
    0x2310540: "Vec$LT$alloy_primitives..log..Log",
    0x29E4C10: "drop_in_place$LT$receipt..Store$GT$",
    0x2B7B530: "OnceCell$LT$T$GT$10initialize",
    0x29F26D0: "Vec$LT$alloy_consensus..block..header..Header",
    0x29E8D50: "receipt..Tail",
    0x29EFCC0: "Vec$LT$api..Row",
    0x29E9590: "receipt..Sealed",
    0x63F0A50: "_Unwind_Resume",
    0x29E6570: "Result$LT$alloc..vec..Vec$LT$alloy_rpc_types_eth..transaction..receipt",
    0x2698760: "Table8position",
    0x2A191E0: "receipt5fetch28_",
    0x29E3F40: "envelope..EthereumTxEnvelope",
    0x2823430: "vec..into_iter..IntoIter",
    0x2327AA0: "4drop17h97e24db2521a56f5E",
    0x2316480: "Option$LT$$RF$T$GT$6cloned",
    0x2327C00: "4drop17h08d9deff5aac51fcE",
    0x22DA790: "7tx_hash",
    0x29F11C0: "drop_in_place$LT$api..Row$GT$",
}
GOT = {
    0x64E2230: ("api7convert", 0x1705060),
    0x64E2248: ("api8assemble", 0x171F7E0),
    0x64DF480: ("_rjem_malloc", 0x6355830),
    0x64DF498: ("12handle_error", 0x141E264),
    0x64DF4A0: ("_rjem_sdallocx", 0x635DE30),
    0x64DF4C0: ("panic_in_cleanup", 0x1680CAB),
    0x64E1360: ("async_fn_resumed_panic", 0x1681E80),
    0x64E1368: ("async_fn_resumed", 0x1681E60),
}
MEMCPY = 0x64DF508
CONSTANTS = {0x4507F0: 5, 0x452990: 2}
NEGATIVES = {
    BLOCK: ("receipt.rs", "Tag::Pending => None", "Tag::Pending => Some(latest)"),
    TX: (STORE, "let idx = index as usize", "let idx = index.wrapping_add(1) as usize"),
}


def check(test, reason):
    if not test:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def normalized(value):
    return json.loads(json.dumps(value, default=bytes.hex, sort_keys=True))


def frame(record):
    check(record is not None, "missing frame")
    return normalized(
        {
            k: v
            for k, v in record.items()
            if k not in ("start", "fde", "lsda_va", "cie_va")
        }
    )


def inputs():
    paths = [HERE / name for name in build.SOURCES] + [
        HERE / "build.py",
        build.DEPS / "Cargo.toml",
        build.DEPS / "Cargo.lock",
        *sorted((build.DEPS / "src").glob("*.rs")),
    ]
    return {
        str(
            p.relative_to(HERE.parent if HERE in p.parents else build.DEPS.parent)
        ): sha(p.read_bytes())
        for p in paths
    }


def symbol(obj, idx):
    name, _, sec, value, _ = obj.syms[idx]
    return obj.text(name) or obj.section_name(sec), sec, value


def data_ref(obj, text_index, idx):
    name, sec, offset = symbol(obj, idx)
    raw = obj.section(sec)
    rels = obj.relocations(sec)
    if name.startswith(".rodata."):
        check(
            not offset and len(raw) == len(rels) * 4 and not any(raw),
            "table placeholders",
        )
        entries = []
        for i, (at, (kind, j, add)) in enumerate(sorted(rels.items())):
            _, ts, value = symbol(obj, j)
            check(at == 4 * i and kind == 2 and ts == text_index, "table relocation")
            entries.append(value + add)
        return {"jump_addends": entries}
    if name.startswith(".LCPI"):
        check(not rels and obj.section_name(sec) == ".rodata.cst16", "literal pool")
        return {"constant": raw[offset : offset + 16].hex()}
    check(
        name.startswith(".data.rel.ro.") and not offset and len(raw) == 24,
        "Location section",
    )
    check(list(rels) == [0] and rels[0][0] == 1, "Location relocation")
    _, ref, add = rels[0]
    _, fs, start = symbol(obj, ref)
    ptr, length, line, column = struct.unpack("<QQII", raw)
    path = obj.section(fs)[start + add : start + add + length]
    check(not ptr and len(path) == length, "Location placeholder")
    return {"location": [path.decode(), line, column]}


def extract(paths):
    output = {}
    for path in paths:
        obj = u.Object(path.read_bytes())
        for names, sec, off, size in obj.functions():
            for start, (_, method, *_) in POLLS.items():
                prefix = f"_ZN7receipt6Server{len(method)}{method}28_"
                if not any(n.startswith(prefix) for n in names):
                    continue
                check(
                    start not in output and not off and size == len(obj.section(sec)),
                    "require one complete STT_FUNC",
                )
                code = obj.section(sec)
                refs = []
                data = {}
                for pos, (kind, idx, add) in sorted(obj.relocations(sec).items()):
                    name, _, _ = symbol(obj, idx)
                    refs.append(
                        {
                            "offset": pos,
                            "type": kind,
                            "width": 4,
                            "addend": add,
                            "symbol": name,
                        }
                    )
                    if kind == 2:
                        data[name] = data_ref(obj, sec, idx)
                output[start] = (
                    code,
                    {
                        "function": names[0],
                        "relocations": refs,
                        "data": data,
                        "compiled_frame": frame(obj.frame(sec, off)),
                    },
                )
    check(output.keys() == POLLS.keys(), "missing compiler body")
    return output


def raw(image, name, address, size):
    section = image.secs[name]
    delta = address - section["address"]
    check(0 <= delta <= section["size"] - size, f"{address:#x} outside {name}")
    offset = section["offset"] + delta
    return image.data[offset : offset + size]


def relative(image, slot):
    return int(image.slots[slot], 16)


def route(image, start):
    method, _, _, poll, lea, vtable, drop, _ = POLLS[start]
    check(poll <= lea <= image.fdes[poll]["end"] - 7, "request poll extent")
    rex, op, modrm, disp = struct.unpack("<BBBi", image.body(lea, 7))
    check(
        rex in (0x48, 0x4C)
        and op == 0x8D
        and modrm & 0xC7 == 5
        and lea + 7 + disp == vtable,
        "request LEA",
    )
    size, align = struct.unpack("<QQ", raw(image, ".data.rel.ro", vtable + 8, 16))
    check(
        (relative(image, vtable), size, align, relative(image, vtable + 24))
        == (drop, 512, 8, start),
        "handler route",
    )
    return {
        "method": method,
        "request": poll,
        "lea": lea,
        "vtable": vtable,
        "drop": drop,
        "size": size,
        "align": align,
    }


def check_data(image, start, base, entry):
    jt = POLLS[start][-1]
    if base == jt:
        lengths = [4, 4, 6 if start == BLOCK else 4]
        count = sum(lengths)
        delta = struct.unpack(f"<{count}i", raw(image, ".rodata", jt, 4 * count))
        check(
            "jump_addends" in entry and len(entry["jump_addends"]) == count,
            "table size",
        )
        offsets, n = [], 0
        for length in lengths:
            for j in range(length):
                # PC32 relocation place advances by j*4 within the current subtable.
                offset = entry["jump_addends"][n + j] - 4 * j
                check(
                    0 <= offset < POLLS[start][2] - start
                    and start + offset == jt + 4 * n + delta[n + j],
                    "table destination",
                )
                offsets.append(offset)
            n += length
        return offsets
    if base in CONSTANTS:
        value = raw(image, ".rodata", base, 16)
        check(
            entry.get("constant") == value.hex()
            and int.from_bytes(value, "little") == CONSTANTS[base],
            "128-bit tag",
        )
        return value.hex()
    check(base in LOCATIONS, "unrecognized PC32 reference")
    length, line, col = struct.unpack("<QII", raw(image, ".data.rel.ro", base + 8, 16))
    path = raw(image, ".rodata", relative(image, base), length).decode()
    check(entry.get("location") == [path, line, col] == LOCATIONS[base], "Location")
    return [path, line, col]


def qualify(image, start, code, compiled, bindings):
    method, _, end, *_, jt = POLLS[start]
    check(
        image.fdes[start]["end"] == end and end - start == len(code),
        "complete #115 FDE",
    )
    target = image.body(start, len(code))
    fields = compiled["relocations"]
    stats = compare(code, target, fields)
    check(
        stats["relocation_qualified"] and not stats["raw_equal"],
        "unmasked text mismatch",
    )
    check(len(fields) == (64 if start == BLOCK else 109), "missing relocation")
    check(
        frame(image.frame(start)) == compiled["compiled_frame"],
        "unwind or LSDA mismatch",
    )
    forward, reverse = bindings
    destinations, data, tables = [], {}, []
    placed = bytearray(code)
    for field in fields:
        pos, kind, add, sym = (field[k] for k in ("offset", "type", "addend", "symbol"))
        check(
            field["width"] == 4 and code[pos : pos + 4] == bytes(4),
            "relocation width or placeholder",
        )
        dest = start + pos + 4 + struct.unpack_from("<i", target, pos)[0]
        base = dest - add - 4
        if kind == 2:
            check(sym in compiled["data"], "missing data symbol")
            if base == jt:
                tables.append(add)
            else:
                check(add == -4, "unexpected data addend")
            data[hex(base)] = check_data(image, start, base, compiled["data"][sym])
        elif kind == 4:
            check(
                add == -4
                and code[pos - 1] == 0xE8
                and base in DIRECT
                and DIRECT[base] in sym,
                f"unexpected direct call {sym} to {base:#x}",
            )
            check(base in image.fdes or base == 0x63F0A50, "direct callee extent")
        else:
            check(kind == 9 and add == -4, "unexpected relocation")
            if base == MEMCPY:
                check(sym == "memcpy", "memcpy symbol")
            else:
                check(
                    base in GOT
                    and GOT[base][0] in sym
                    and relative(image, base) == GOT[base][1],
                    "unexpected GOT destination",
                )
        check(
            forward.setdefault(sym, base) == base
            and reverse.setdefault(base, sym) == sym,
            "symbol and destination are not one-to-one",
        )
        struct.pack_into("<i", placed, pos, forward[sym] + add - start - pos)
        destinations.append({"offset": pos, "address": hex(dest), "base": hex(base)})
    check(placed == target, "relocation placement")
    check(tables == [-4, 12, 28], "three jump tables")
    check(
        len({f["symbol"] for f in fields}) == (29 if start == BLOCK else 39),
        "symbol count",
    )
    addresses = {key: image.frame(start)[key] for key in ("fde", "lsda_va", "cie_va")}
    return dict(
        name=method,
        start=start,
        end=end,
        route=route(image, start),
        **addresses,
        **compiled,
        source_body_sha256=sha(code),
        target_body_sha256=sha(target),
        **stats,
        targets=destinations,
        resolved_data=data,
    )


def reject_bad_evidence(image, start, code, item):
    def reject(reason, body, obj):
        try:
            qualify(image, start, body, obj, ({}, {}))
        except ValueError:
            return
        raise ValueError(f"accepted {reason}")

    reject("short body", code[:-1], item)
    reject("damaged opcode", bytes([code[0] ^ 1]) + code[1:], item)
    for change in [
        "omitted field",
        "call destination",
        "table entry",
        "Location",
        "landing pad",
    ]:
        bad = copy.deepcopy(item)
        refs, data = bad["relocations"], bad["data"]
        if change == "omitted field":
            refs.pop(0)
        elif change == "call destination":
            next(r for r in refs if r["type"] == 4)["symbol"] = "unrelated_helper"
        elif change == "table entry":
            next(v for v in data.values() if "jump_addends" in v)["jump_addends"][
                1
            ] += 1
        elif change == "Location":
            next(v for v in data.values() if "location" in v)["location"][2] += 1
        else:
            bad["compiled_frame"]["sites"][0][2] += 1
        reject(change, code, bad)
    if start == TX:
        bad = copy.deepcopy(item)
        next(v for v in bad["data"].values() if "constant" in v)["constant"] = bytes(
            16
        ).hex()
        reject("wrong literal", code, bad)


def source_controls(image, work, deps):
    controls = {}
    for start, change in NEGATIVES.items():
        variant = extract(
            build.compile_objects(work / f"wrong-{start:x}", deps, change)
        )
        code, item = variant[start]
        length = POLLS[start][2] - start
        outside = None
        if len(code) == length:
            stats = compare(code, image.body(start, length), item["relocations"])
            outside = stats["non_relocation_difference_offsets"]
            check(outside, "semantic variant matched")
        controls[hex(start)] = {
            "source": change[0],
            "before": change[1],
            "after": change[2],
            "size": len(code),
            "sha256": sha(code),
            "outside_fields": outside,
        }
    return controls


def verify(image, source, controls):
    check(u.SHA256 == SHA == sha(image.data), "target digest")
    dynamic = image.secs[".rela.dyn"]
    rels = struct.iter_unpack(
        "<QQq", image.data[dynamic["offset"] : dynamic["offset"] + dynamic["size"]]
    )
    check(
        [(info, add) for slot, info, add in rels if slot == MEMCPY]
        == [(7 << 32 | 6, 0)]
        and list(image._symtab(".dynsym", ".dynstr"))[7][0] == "memcpy",
        "memcpy binding",
    )
    records, blob = [], bytearray()
    forward, reverse = {}, {}
    for start in POLLS:
        code, item = source[start]
        row = qualify(image, start, code, item, (forward, reverse))
        reject_bad_evidence(image, start, code, item)
        row["source_offset"] = len(blob)
        records.append(row)
        count = len(row["relocations"])
        print(
            f"{row['name']} {start:#x}..{row['end']:#x} bytes={len(code)} "
            f"raw_equal={row['raw_equal_bytes']} relocations={count} "
            f"unmasked_equal={row['equal_non_relocation_bytes']} "
            f"exception_sites={len(row['compiled_frame']['sites'])}"
        )
        blob.extend(code)
    wanted = (
        set(DIRECT)
        | set(GOT)
        | set(LOCATIONS)
        | set(CONSTANTS)
        | {MEMCPY, POLLS[TX][-1], POLLS[BLOCK][-1]}
    )
    check(reverse.keys() == wanted, "binding census")
    print(
        f"Unique compiler symbols and target bases {len(forward)}. Rejected 15 corruption controls."
    )
    check(set(controls) == {hex(s) for s in NEGATIVES}, "source control set")
    for key, variant in controls.items():
        start = int(key, 16)
        check(
            tuple(variant[k] for k in ("source", "before", "after"))
            == NEGATIVES[start],
            "source change",
        )
        outside = variant["outside_fields"]
        check(
            variant["size"] == (3892 if start == BLOCK else 5568)
            and (
                outside is None
                if start == BLOCK
                else outside
                and outside == sorted(set(outside))
                and min(outside) >= 0
                and max(outside) < 5568
            ),
            "source control comparison",
        )
        check(len(bytes.fromhex(variant["sha256"])) == 32, "source control hash")
        diff = (
            "size mismatch"
            if outside is None
            else f"{len(outside)} differences outside fields"
        )
        print(
            f"{key} rejected source control {variant['after']!r} ({variant['size']} bytes, {diff})"
        )
    result = {
        "target": "node115",
        "target_sha256": SHA,
        "component": "evm-rpc",
        "inputs": inputs(),
        "records": records,
        "controls": controls,
    }
    return bytes(blob), result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--rebuild", action="store_true")
    cli.add_argument("--write", action="store_true")
    cli.add_argument(
        "--target-dir", type=Path, default=ROOT / "work/receipt-handlers-115"
    )
    args = cli.parse_args()
    image = u.load_target()
    published = b"".join(path.read_bytes() for path in BATCHES)
    print("Linux x86-64 #115", SHA)
    if args.rebuild:
        version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
        check("host: x86_64-unknown-linux-gnu" in version, "wrong rustc host")
        print(version.strip())
        target = args.target_dir.resolve()
        deps = build.dependencies(target)
        with tempfile.TemporaryDirectory(dir=target) as folder:
            work = Path(folder)
            source = extract(build.compile_objects(work / "one", deps))
            check(
                extract(build.compile_objects(work / "two", deps)) == source,
                "non-repeatable compilation",
            )
            print(
                "Two independent Rust builds agree including operands, compiler data and unwind records."
            )
            controls = source_controls(image, work, deps)
    else:
        check(not args.write, "--write requires --rebuild")
        stored = json.loads((HERE / "records.json").read_bytes())
        controls = stored["controls"]
        source = {}
        for row in stored["records"]:
            begin = row["source_offset"]
            source[row["start"]] = (
                published[begin : begin + row["bytes"]],
                {
                    k: row[k]
                    for k in ("function", "relocations", "data", "compiled_frame")
                },
            )
    blob, result = verify(image, source, controls)
    check(blob == published, "independent build differs from registered compiler images")
    if args.write:
        (HERE / "records.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    check(json.loads((HERE / "records.json").read_bytes()) == result, "committed evidence changed")
    print("PASS two complete receipt poll comparisons, 9567 bytes.")


if __name__ == "__main__":
    main()
