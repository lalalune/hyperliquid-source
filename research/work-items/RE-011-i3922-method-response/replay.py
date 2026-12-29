"""RE-011 #3922. Recheck the two MethodResponse FDEs without running either executable."""
import argparse
import copy
import csv
import json
import re
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE), str(ROOT / "tools")]
from byte_progress import compare, digest, unique_object  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402
from response_build import METHOD, PATH, SOURCE, build, check, extract, prepare  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# FDE, exclusive end, incoming poll FDE, direct call, serializer, label.
SPECS = {
    "hash": (0x17019E0, 0x17023A5, 0x16B3DD0, 0x16B4324, 0x1767C80, "B256"),
    "fees": (0x22D7A70, 0x22D84D4, 0x2D0BEE0, 0x2D0CB3E, 0x260B360, "FeeHistory"),
}
SHARD = "evm-rpc-method-response.json"


class Node:
    def __init__(self):
        self.elf = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        check(digest(self.elf) == SHA, "node #115 SHA-256")
        self.sections = {s["name"]: s for s in sections(self.elf) if s["address"]}
        self.fdes = {r["start"]: r for r in eh_frame_records(self.elf, list(self.sections.values()))[1]}
        self.relative, self.imports = {}, {}
        names = self.section(".dynstr")
        symbols = self.section(".dynsym")
        for section in (".rela.dyn", ".rela.plt"):
            for address, info, addend in struct.iter_unpack("<QQq", self.section(section)):
                if info == 8:
                    self.relative[address] = addend
                elif info & 0xFFFFFFFF in (6, 7):
                    index = struct.unpack_from("<I", symbols, (info >> 32) * 24)[0]
                    self.imports[address] = names[index:names.index(b"\0", index)].decode()
        with (HERE.parent / "RE-011-i3922-evm-rpc-function-inventory/inventory.tsv").open() as f:
            self.inventory = {(int(row["start_va"], 16), int(row["end_va"], 16))
                              for row in csv.DictReader(f, delimiter="\t")
                              if row["set"] == "library" and row["note"] == "jsonrpsee-core"}
        import byte_progress
        for w in byte_progress.load_registry(ROOT)["windows"]:
            if w.get("target") == "node115" and w.get("dependency"):
                self.inventory.add((w["start"], w["end"]))

    def section(self, name):
        s = self.sections[name]
        return self.elf[s["offset"]:s["offset"] + s["size"]]

    def read(self, va, size):
        for s in self.sections.values():
            if s["address"] <= va and va + size <= s["address"] + s["size"]:
                pos = va - s["address"] + s["offset"]
                return self.elf[pos:pos + size]
        raise ValueError(f"unmapped VA {va:#x}")

    def rel32(self, va):
        return va + 4 + struct.unpack("<i", self.read(va, 4))[0]


def check_data(node, start, va, item):
    if "branches" in item:
        jumps = [va + x - start for x in struct.unpack("<8i", node.read(va, 32))]
        check(jumps == item["branches"], "switch entries")
    elif "literal" in item:
        raw = bytes.fromhex(item["literal"])
        check(raw and raw == node.read(va, len(raw)), "literal")
    elif "location" in item:
        _, length, line, column = struct.unpack("<QQII", node.read(va, 24))
        check(node.read(node.relative[va], length).endswith(b"/jsonrpsee-core/src/server/method_response.rs")
              and [PATH, line, column] == item["location"], "panic location")
    else:
        check(bytes.fromhex(item["vtable"]) == node.read(va, 32), "vtable layout")
        slots = [o for o in range(0, 32, 8) if va + o in node.relative]
        check(slots == item["slots"] and all(node.relative[va + o] in node.fdes for o in slots),
              "vtable slots")


def qualify(node, key, source, info, source_offset):
    start, end, caller, call, encoder, ty = SPECS[key]
    check((start, end) in node.inventory and node.fdes[start]["end"] == end, "inventory and FDE")
    check(caller <= call < node.fdes[caller]["end"] - 4 and node.read(call, 1) == b"\xe8"
          and node.rel32(call + 1) == start, "incoming poll call")
    check(info["symbol"].startswith(METHOD), "compiler symbol")
    lsda = bytes.fromhex(info["lsda"])
    check(len(lsda) == {"hash": 176, "fees": 164}[key]
          and lsda == node.read(node.fdes[start]["lsda"], len(lsda)), "LSDA")
    body = node.read(start, end - start)
    fields = info["relocations"]
    result = compare(source, body, fields)
    check(result["relocation_qualified"] and not result["raw_equal"], "non-relocation difference")
    check(len(fields) == len(info["symbols"]) == {"hash": 71, "fees": 74}[key], "field count")
    check(set(info["data"]) == {str(f["offset"]) for f in fields if f["type"] == 2}, "data coverage")
    bindings, reverse, serializers = {}, {}, []
    for field, symbol in zip(fields, info["symbols"], strict=True):
        off, kind = field["offset"], field["type"]
        check(field["width"] == 4 and field["addend"] == -4 and kind in (2, 4, 9)
              and source[off:off + 4] == bytes(4), "unlinked relocation")
        dest = node.rel32(start + off)
        record = {"va": dest}
        if kind == 2:
            check_data(node, start, dest, info["data"][str(off)])
        elif kind == 4:
            check(source[off - 1] == 0xE8, "direct call")
            if symbol == "_Unwind_Resume":
                check(node.read(dest, 2) == b"\xff\x25"
                      and node.imports.get(node.rel32(dest + 2)) == symbol, "unwind import")
            else:
                check(dest in node.fdes, "direct target FDE")
            if "9serialize17h" in symbol:
                serializers.append(dest)
        elif dest in node.relative:
            record["pointee"] = node.relative[dest]
        else:
            check(symbol == node.imports.get(dest) == "memcpy", "import slot")
            record["import"] = symbol
        check(bindings.setdefault(symbol, record) == record and reverse.setdefault(dest, symbol) == symbol,
              "inconsistent symbol binding")
    check(serializers == [encoder], "serializer call")
    if key == "fees":
        drops = [bindings[s]["va"] for s in bindings if "fee..FeeHistory" in s]
        check(sorted(drops) == [0x22F9780, 0x22FB1B0], "FeeHistory drops")
    peers = [a for a, f in node.fdes.items() if f["end"] - a == len(source)]
    matches = [a for a in peers if compare(source, node.read(a, len(source)), fields)["relocation_qualified"]]
    check(matches == [start], "same-length census")
    return dict(info, key=key, start=start, end=end, caller=caller, call=call, encoder=encoder,
                label=f"jsonrpsee-core 0.26.1 MethodResponse::response::<{ty}>",
                length=len(source), source_offset=source_offset, source_body_sha256=digest(source),
                target_body_sha256=digest(body), bindings=bindings, same_length_fdes=sorted(peers),
                comparison=result)


def controls(node, key, source, info):
    for control in ("opcode", "truncated", "mask", "symbol", "LSDA", "switch", "literal", "line"):
        changed = copy.deepcopy(info)
        code = bytearray(source)
        if control == "opcode":
            code[0] ^= 1
        elif control == "truncated":
            code.pop()
        elif control == "mask":
            changed["relocations"][0]["offset"] += 1
        elif control == "symbol":
            changed["symbols"][0] = changed["symbols"][1]
        elif control == "LSDA":
            changed["lsda"] = changed["lsda"][2:]
        elif control == "switch":
            next(x for x in changed["data"].values() if "branches" in x)["branches"][0] += 1
        elif control == "literal":
            next(x for x in changed["data"].values() if "literal" in x)["literal"] = "ff"
        else:
            next(x for x in changed["data"].values() if "location" in x)["location"][1] += 1
        try:
            qualify(node, key, bytes(code), changed, 0)
        except ValueError:
            continue
        raise ValueError("control accepted: " + control)


def comparable(doc):
    """Ignore only the numeric ThinLTO module suffix on promoted internal symbols."""
    def canonical(symbol):
        return re.sub(r"\.llvm\.[0-9]+$", ".llvm", symbol)

    result = copy.deepcopy(doc)
    for row in result["records"]:
        row["symbols"] = [canonical(s) for s in row["symbols"]]
        names = {canonical(s): value for s, value in row["bindings"].items()}
        check(len(names) == len(row["bindings"]), "ambiguous ThinLTO names")
        row["bindings"] = names
    return result


def windows(doc):
    directory = HERE.relative_to(ROOT).as_posix()
    evidence = directory + "/records.json"
    rows = []
    for i, rec in enumerate(doc["records"]):
        if rec["start"] == 0x17019e0:  # Already registered as node115-unit-sweep-17019e0.
            continue
        rows.append(dict(
            id=f"node115-evm-rpc-response-{rec['start']:x}", target="node115", component="evm-rpc",
            dependency="vendored-crates", start=rec["start"], end=rec["end"], label=rec["label"],
            source_kind="Rust 1.95.0 locked ThinLTO harness, post-LTO ET_REL",
            boundary_basis="Full FDE and STT_FUNC, matching LSDA and 8-way switch, same-size FDE census",
            target_body_sha256=rec["target_body_sha256"], evidence=evidence,
            source=dict(path=directory + "/bodies.bin", encoding="binary", offset=rec["source_offset"],
                        length=rec["length"], body_sha256=rec["source_body_sha256"]),
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(schema_version=1, windows=rows)


def main():
    ap = argparse.ArgumentParser()
    modes = ap.add_mutually_exclusive_group()
    modes.add_argument("--prepare", type=Path, help="prepare both source trees for cargo fetch")
    modes.add_argument("--rebuild", action="store_true", help="build from locked sources offline")
    modes.add_argument("--objects", nargs=2, type=Path, metavar=("HASH_DEPS", "FEES_DEPS"))
    ap.add_argument("--export", type=Path, help="write a fresh comparison to an empty scratch directory")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.prepare:
        for key in SOURCE:
            print(prepare(args.prepare.resolve(), key))
        return
    check(not args.export or args.objects or args.rebuild, "export requires compiler objects")
    node = Node()
    if not args.export:
        old = json.loads((HERE / "records.json").read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        original = (HERE / "bodies.bin").read_bytes()
    records, blob = [], bytearray()
    for i, (key, (a, b, *_)) in enumerate(SPECS.items()):
        if args.rebuild:
            with tempfile.TemporaryDirectory() as tmp:
                code, info = extract(build(Path(tmp), key), key)
        elif args.objects:
            code, info = extract(args.objects[i], key)
        else:
            code = original[len(blob):len(blob) + b - a]
            rec = old["records"][i]
            info = {k: rec[k] for k in ("symbol", "relocations", "symbols", "data", "lsda")}
        record = qualify(node, key, code, info, len(blob))
        if args.self_test:
            controls(node, key, code, info)
        records.append(record)
        blob.extend(code)
        stats = record["comparison"]
        print(f"{a:#x}..{b:#x} {len(code)} B, {stats['raw_equal_bytes']} raw equal, "
              f"{stats['equal_non_relocation_bytes']}/{stats['non_relocation_bytes']} outside "
              f"{len(info['relocations'])} relocations, {len(record['bindings'])} symbol bindings, "
              f"LSDA {len(info['lsda']) // 2} B equal, 1/{len(record['same_length_fdes'])} same-size FDEs")
    doc = dict(target_sha256=SHA, bodies_sha256=digest(blob), records=records)
    if args.export:
        out = args.export
        out.mkdir(parents=True, exist_ok=False)
        (out / "bodies.bin").write_bytes(blob)
        (out / "records.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
        (out / SHARD).write_text(json.dumps(windows(doc), indent=2) + "\n", encoding="utf-8")
    else:
        if args.objects or args.rebuild:
            check(comparable(doc) == comparable(old), "compiler records differ")
            print("Rebuild verified (numeric .llvm suffixes excluded from cross-build name checks).")
        else:
            check(doc == old, "committed compiler evidence differs")
        check(blob == original, "unlinked compiler bodies differ")
        actual = json.loads((ROOT / "research/byte-windows" / SHARD).read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        check(actual == windows(doc), "registration differs")
    if args.self_test:
        print("Rejected opcode, extent, mask, symbol, LSDA, switch, literal and location mutations per FDE.")
    print(f"PASS node #115 {SHA} compiler bodies {digest(blob)}")


if __name__ == "__main__":
    main()
