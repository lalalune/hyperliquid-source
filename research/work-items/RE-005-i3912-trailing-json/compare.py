"""Static comparison of the whole pretty-JSON TrailingStopOrderAction writer."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct

from witness import c, END, HERE, LOCATIONS, NODE, SHA, START, Witness, location, predict

OLD = HERE.parent / "RE-005-node115-m-action-wire-a"
BASIS = "7f21f18d2f99514a8d8d5c84635931ecb883bada"
COMPARE = c.arms.compare
SIZE = END - START
DATA_SITES = {(685, 42): "map_location", (2063, 21): "open_location", (2048, 9): "end_location"}
GOT = ("syntax", "panic_const_add_overflow", "panic_const_sub_overflow", "panic")


def branch_edges(body):
    instructions = c.decode(body)
    starts = {insn.address for insn in instructions}
    edges = []
    for insn in instructions:
        if insn.mnemonic.startswith("j"):
            dest = int(insn.op_str, 16)
            assert dest in starts
            edges.append([insn.address, insn.mnemonic, dest])
    assert (len(starts), len(edges)) == (634, 83)
    return edges


def role(image, dst, row):
    """Derive role from the compiled symbol or local linked data, never target operands."""
    name = row["symbol"]
    if row["kind"] == 2:
        if dst in image.relative:
            info = location(image, dst)
            assert name.startswith(".data.rel.ro.")
            return DATA_SITES[info["line"], info["column"]]
        assert name.startswith(".rodata.")
        word, = [s for s in c.NAMES if image.read(dst, len(s)) == s.encode()]
        return word
    if row["kind"] == 9:
        return "memcpy" if name == "memcpy" else next(x for x in GOT if x in name)
    assert row["kind"] == 4
    helper, = [s for s in c.CALLS.values() if s not in GOT and s in name]
    return helper


def place(raw, rows, plan):
    """Fill only compiler-emitted ELF PC32, PLT32 and GOTPCREL slots, S + A - P."""
    if len(raw) != SIZE or len(rows) != 61 or len(plan) != len(rows):
        raise ValueError("wrong ELF extent or operand count")
    out = bytearray(raw)
    fields = c.references(c.decode(raw))
    if fields != [r["offset"] for r in rows]:
        raise ValueError("RELA fields disagree with a complete decode")
    end = 0
    for row, pair in zip(rows, plan, strict=True):
        k = row["offset"]
        if (k < end or row["width"] != 4 or row["addend"] != -4 or row["kind"] not in (2, 4, 9)
                or raw[k:k + 4] != bytes(4) or pair["offset"] != k):
            raise ValueError("unexpected relocation")
        struct.pack_into("<i", out, k, pair["destination"] + row["addend"] - (START + k))
        end = k + 4
    return bytes(out)


def helper_records(folder, record, image, node):
    """Compare the direct callees against their own object sections, without extra credit."""
    needed = {}
    for pair, row in zip(record["placements"], record["relocations"], strict=True):
        name = pair["role"]
        if name not in c.CALLS.values():
            continue
        target = pair["destination"]
        source = pair["linked_destination"]
        if row["kind"] == 9:
            target, source = node.relative[target], image.relative[source]
        assert c.CALLS[target] == name
        item = (row["symbol"].removeprefix(".text."), target, source)
        assert needed.setdefault(name, item) == item
    assert len(needed) == 11
    checks = {}
    for path in sorted(folder.glob("*.o")):
        data = path.read_bytes()
        symbols = {s: role for role, (s, _, _) in needed.items() if s.encode() in data}
        if not symbols:
            continue
        elf = c.arms.ELFFile(c.arms.BytesIO(data))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name not in symbols or not sym["st_size"]:
                continue
            name = symbols[sym.name]
            _, dst, src = needed[name]
            source, target = image.body(src), node.body(dst)
            sec = elf.get_section(sym["st_shndx"])
            off, n = sym["st_value"], sym["st_size"]
            raw = sec.data()[off:off + n]
            if n != len(source):
                continue
            table = elf.get_section_by_name(".rela" + sec.name)
            rows = [dict(offset=r["r_offset"] - off, width=4,
                         kind=r["r_info_type"], addend=r["r_addend"])
                    for r in table.iter_relocations()
                    if off <= r["r_offset"] < off + n] if table else []
            if not COMPARE(raw, source, rows)["relocation_qualified"]:
                continue
            item = dict(source=hex(src), target=hex(dst), object_sha256=c.digest(raw),
                        source_sha256=c.digest(source), target_sha256=c.digest(target),
                        compiled_length=n, target_length=len(target), relocations=rows,
                        source_frame=image.frames[src], target_frame=node.frames[dst])
            if n == len(target):
                item["comparison"] = COMPARE(raw, target, rows)
                item["linked_comparison"] = COMPARE(source, target, rows)
            if all(item[k]["lsda"] is None for k in ("source_frame", "target_frame")):
                item.update(source_unwind=image.unwind(src), target_unwind=node.unwind(dst))
            assert checks.setdefault(name, item) == item
    assert checks.keys() == needed.keys(), needed.keys() - checks.keys()
    return checks


def resolve(image, start, raw, rows, destinations):
    linked = image.body(start)
    assert c.references(c.decode(linked)) == [r["offset"] for r in rows]
    assert COMPARE(raw, linked, rows)["relocation_qualified"]
    assert Counter(r["kind"] for r in rows) == {2: 13, 4: 41, 9: 7}
    plan, linked_refs = [], {}
    for row in rows:
        k = row["offset"]
        dst = c.pc(linked, start, k)
        name = role(image, dst, row)
        assert linked_refs.setdefault(name, dst) == dst
        plan.append(dict(offset=k, role=name, destination=destinations[name],
                         linked_destination=dst))
    assert linked_refs.keys() == destinations.keys()
    c.memcopy(image, linked_refs["memcpy"])
    locs = {key: location(image, linked_refs[key]) for key in LOCATIONS}
    return plan, locs


def previous(target, rows):
    candidate = json.loads((OLD / "candidate.json").read_text(encoding="utf-8"))
    candidate["label"] += "; unmatched same-extent candidate"
    raw = (OLD / "body.bin").read_bytes()
    report = json.loads((OLD / "comparison.json").read_text(encoding="utf-8"))
    assert candidate["target_body_sha256"] == c.digest(target)
    assert candidate["source"]["body_sha256"] == c.digest(raw)
    assert report["target_sha256"] == SHA
    raw_cmp = COMPARE(raw, target, [])
    assert raw_cmp["raw_difference_offsets"] == report["raw_difference_offsets"]
    assert raw_cmp["raw_equal_bytes"] == 1534
    moved = [[a["offset"], b["offset"]] for a, b in
             zip(rows, report["object_relocations"], strict=True) if a["offset"] != b["offset"]]
    assert moved == report["shifted_operands"] and len(moved) == 25
    return dict(registration=candidate, raw_equal_bytes=1534, shifted_operands=moved)


def rebuild(folder, destinations, predictions):
    pre, addr, _, before, before_rows = c.epoch.candidate(folder / "pre", c.NAMES[0])
    assert len(before) == 2687
    assert COMPARE(before, pre.body(addr), before_rows)["relocation_qualified"]
    image, start, symbol, raw, rows = c.epoch.candidate(folder / "post", c.NAMES[0])
    assert len(raw) == SIZE and len(rows) == 61
    sym, = [s for s in image.elf.get_section_by_name(".symtab").iter_symbols()
            if s.name == symbol and s["st_size"]]
    assert sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == start
    plan, locations = resolve(image, start, raw, rows, destinations)
    placed = place(raw, rows, plan)

    # First comparison with any target byte of this function.
    node = c.Image(NODE, SHA)
    target, linked = node.body(START), image.body(start)
    assert placed == target
    assert node.unwind(START) == image.unwind(start)
    assert branch_edges(raw) == branch_edges(linked) == branch_edges(target)
    bindings = c.bindings(node, START, rows, True)
    for ref, pair in zip(bindings, plan, strict=True):
        assert ref["offset"] == pair["offset"] and int(ref["destination"], 16) == pair["destination"]
        tag = ref.get("literal") or ref.get("helper") or ref.get("external")
        assert pair["role"] == tag if tag else pair["role"] in LOCATIONS
    record = dict(start=START, end=END, target_body_sha256=c.digest(target),
                  source_offset=0, source_body_sha256=c.digest(raw), symbol=symbol, relocations=rows,
                  target_frame=node.frames[START], source_frame=image.frames[start],
                  unwind=node.unwind(START), caller=c.caller(node, START, True),
                  local_caller=c.caller(image, start, False), local_body_hex=linked.hex(),
                  placements=plan, target_bindings=bindings, source_locations=locations,
                  local_branches=branch_edges(raw), comparison=COMPARE(raw, target, rows),
                  linked_comparison=COMPARE(linked, target, rows),
                  placement_comparison=COMPARE(placed, target, []),
                  pre_pass=dict(length=len(before), sha256=c.digest(before), relocations=before_rows),
                  previous=previous(target, rows))
    record["helpers"] = helper_records(folder / "post", record, image, node)
    return dict(target_sha256=SHA, base=BASIS, predictions=predictions,
                records=[record]), raw, placed, before


def check(doc, raw, placed, before, destinations, predictions):
    assert doc["target_sha256"] == SHA and doc["predictions"] == predictions
    record, = doc["records"]
    rows, plan = record["relocations"], record["placements"]
    assert len(rows) == len(plan) == 61
    assert Counter(r["kind"] for r in rows) == {2: 13, 4: 41, 9: 7}
    assert (record["start"], record["end"]) == (START, END)
    assert all(destinations[p["role"]] == p["destination"] for p in plan)
    assert {p["role"] for p in plan} == destinations.keys()
    assert place(raw, rows, plan) == placed
    node = c.Image(NODE, SHA)
    target = node.body(START)
    assert target == placed and c.digest(target) == record["target_body_sha256"]
    assert record["source_offset"] == 0 and c.digest(raw) == record["source_body_sha256"]
    assert c.digest(before) == record["pre_pass"]["sha256"] and len(before) == 2687
    assert record["previous"] == previous(target, rows)
    assert record["caller"] == c.caller(node, START, True)
    assert record["target_frame"] == node.frames[START]
    assert record["unwind"] == node.unwind(START)
    assert record["source_frame"]["end"] - record["source_frame"]["start"] == SIZE
    assert record["target_bindings"] == c.bindings(node, START, rows, True)
    linked = bytes.fromhex(record["local_body_hex"])
    assert COMPARE(raw, linked, rows)["relocation_qualified"]
    assert record["local_branches"] == branch_edges(raw) == branch_edges(target) == branch_edges(linked)
    assert COMPARE(raw, target, rows) == record["comparison"]
    assert COMPARE(linked, target, rows) == record["linked_comparison"]
    assert COMPARE(placed, target, []) == record["placement_comparison"]
    assert record["comparison"]["relocation_qualified"]
    assert record["comparison"]["raw_equal_bytes"] == 2432
    for p in plan:
        k = p["offset"]
        assert c.pc(linked, record["source_frame"]["start"], k) == p["linked_destination"]
        assert c.pc(placed, START, k) == p["destination"]
    print("Registered control 1534/2667 raw, 25 shifted fields. Pre-pass control", len(before))
    print("Object", c.digest(raw), "2432/2667 raw, 2423/2423 fixed")
    print("Target", c.digest(target), "2667/2667 after placement, zero masks")
    print("634 instructions, 83 branches, 61 ELF fields, 25 distinct destinations, CIE/CFI agree")
    for name, item in sorted(record["helpers"].items()):
        addr = int(item["target"], 16)
        assert c.digest(node.body(addr)) == item["target_sha256"]
        assert node.frames[addr] == item["target_frame"]
        assert c.CALLS[addr] == name
        print("helper", name, hex(addr), item["compiled_length"], "vs", item["target_length"],
              item.get("comparison", {}).get("non_relocation_difference_offsets", "extent differs"))
    for n in range(len(plan)):
        wrong = plan.copy()
        wrong[n] = dict(plan[n], destination=plan[n]["destination"] + 8)
        assert place(raw, rows, wrong) != target
        assert not COMPARE(raw, target, rows[:n] + rows[n + 1:])["relocation_qualified"]
    for altered in (raw[:-1], raw + bytes(1), before):
        try:
            place(altered, rows, plan)
        except ValueError:
            continue
        raise AssertionError("accepted incorrect size")
    slots = {p["offset"] + i: p for p in plan for i in range(4)}
    for k in range(SIZE):
        damaged = bytearray(target)
        damaged[k] ^= 1
        if k in slots:
            p = slots[k]
            assert c.pc(damaged, START, p["offset"]) != p["destination"]
        else:
            assert not COMPARE(raw, damaged, rows)["relocation_qualified"]
    print("Rejected 2423 fixed-byte flips, 244 displacement flips, 61 destination shifts, "
          "61 omitted fields, 3 wrong extents")


def stable_symbols(value):
    """Ignore only rustc metadata salts for cross-checkout report comparison."""
    if isinstance(value, list):
        return [stable_symbols(x) for x in value]
    if not isinstance(value, dict):
        return value
    out = {k: stable_symbols(v) for k, v in value.items()}
    if "symbol" in out:
        name = re.sub(r"17h[0-9a-f]{16}E(?=\.llvm\.|$)", "17hE", out["symbol"])
        name = re.sub(r"\.llvm\.[0-9]+$", ".llvm", name)
        out["symbol"] = re.sub(r"\.Lanon\.[0-9a-f]{32}\.", ".Lanon.", name)
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("verification requires Python assertions")
    if args.write and not args.builds:
        parser.error("--write requires two independent builds")
    print(HERE.name, "node #115", SHA)
    predictions = predict(Witness())
    files = [HERE / x for x in ("comparison.json", "object.bin", "placed.bin", "pre.bin")]
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        result = rebuild(a, *predictions)
        assert result == rebuild(b, *predictions)
        print("Two rebuilt body sets and full reports identical")
        if args.write:
            files[0].write_text(json.dumps(result[0], indent=1) + "\n", encoding="utf-8")
            for f, blob in zip(files[1:], result[1:], strict=True):
                f.write_bytes(blob)
    doc = json.loads(files[0].read_text(encoding="utf-8"))
    blobs = tuple(f.read_bytes() for f in files[1:])
    if args.builds:
        assert stable_symbols(doc) == stable_symbols(result[0]) and blobs == result[1:]
    check(doc, *blobs, *predictions)


if __name__ == "__main__":
    main()
