"""Report first-hop linked helper comparisons separately. No helper windows are registered."""
import argparse
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

from verify import HERE, Image, check, digest, i32


def inspect(elf, image, doc):
    by_name = elf.get_section_by_name(".symtab")
    fields = [(r["r_offset"], r["r_info_type"]) for r in
              elf.get_section_by_name(".rela.text").iter_relocations()]
    text = elf.get_section_by_name(".text")
    code = text.data()
    bindings = {}
    for row in doc["records"]:
        for field, ref in zip(row["relocations"], row["references"], strict=True):
            dst = ref["destination"]
            if dst in image.fdes:
                bindings[dst] = field["symbol"]
    for crate, objects in doc["data"].items():
        for label, obj in objects.items():
            for edge in obj["edges"]:
                if edge["symbol"] not in objects:
                    slot = doc["bindings"][crate][label] + edge["offset"]
                    bindings[image.relative(slot)] = edge["symbol"]
    check(len(bindings) == 21, "helper destinations")
    equal = 0
    for dst, name in sorted(bindings.items()):
        s, = by_name.get_symbol_by_name(name.removeprefix(".text."))
        pc, length = s["st_value"], s["st_size"]
        off = pc - text["sh_addr"]
        check(s["st_info"]["type"] == "STT_FUNC" and 0 <= off < off + length <= len(code), "linked function")
        raw = code[off:off + length]
        body = image.raw(dst, image.fdes[dst]["end"] - dst)
        rels = [(va - pc, k) for va, k in fields if pc <= va < pc + length]
        mask = {o + b for o, k in rels if k in (2, 4, 9, 41, 42) for b in range(4)}
        delta = [i for i, (a, b) in enumerate(zip(raw, body)) if a != b]
        other = [i for i in delta if i not in mask]
        if dst == 0x2F1DFD0:
            check(rels == [(6, 2)] and len(raw) == len(body) == 14, "private_type_id load")
            constants = elf.get_section_by_name(".rodata")
            index = pc + 10 + i32(raw, 6) - constants["sh_addr"]
            check(0 <= index <= constants["sh_size"] - 16, "TypeId bounds")
            probe_id = constants.data()[index:index + 16]
            node_id = image.raw(dst + 10 + i32(body, 6), 16)
            print("private_type_id constant probe", probe_id.hex(), "node", node_id.hex())
        ok = len(raw) == len(body) and not other
        equal += int(ok)
        print(f"{dst:#x} source={length} target={len(body)}", "equal-outside-PC-fields" if ok else "open",
              name, "linked_sha256=" + digest(raw), "target_sha256=" + digest(body),
              "fields=" + ",".join(f"{o}/{t}" for o, t in rels),
              f"raw_equal_in_overlap={min(length, len(body))-len(delta)}",
              "other_offsets=" + (",".join(map(str, other)) if length == len(body) else "size-difference"))
    print("linked helper equal outside PC fields", equal, "of", len(bindings))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("probe", type=Path)
    args = ap.parse_args()
    with args.probe.open("rb") as f:
        inspect(ELFFile(f), Image(), json.loads((HERE / "records.json").read_text()))
