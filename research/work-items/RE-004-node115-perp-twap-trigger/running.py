"""Compare both complete running bodies. No masks or registry credit."""
import argparse
import io
import json
import struct
from pathlib import Path

from census import (HERE, DIGEST, ELFFile, bind, callers, check, cs, decode, eh_frame_records,
                    references, ref, sha, unwind)
from boundaries import RUNNING, COPY, running_cases

END = 0x2a81f22
CALLS = [0x229dbe6, 0x2c2f30c, 0x2d2dac4, 0x2d2fd9b, 0x2d32fa7]


def analyze(directory):
    image = ref.x.load_image(expected=DIGEST)
    check(image.exact_fde(RUNNING) == (RUNNING, END), "target FDE")
    frame, = [r for r in eh_frame_records(image.blob, image.sections)[1] if r["start"] == RUNNING]
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in
               directory.glob("view_probe*perp_view*rcgu.o.rcgu.o")]
    obj, = [o for o in objects if o.get_section_by_name(".text.running")]
    section = obj.get_section_by_name(".text.running")
    body = section.data()
    symbol, = obj.get_section_by_name(".symtab").get_symbol_by_name("running")
    check(symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_value"] == 0
          and obj.get_section(symbol["st_shndx"]).name == section.name
          and symbol["st_size"] == len(body) == 1192, "object extent")
    target = ref.blob_at(image, RUNNING, END - RUNNING)
    a, b = decode(target, RUNNING), decode(body, 0)
    check((len(a), len(b)) == (264, 262), "instruction counts")
    # Map target instruction numbers to source. The zero store at 109-110
    # recurs at 238-239 on the second edge, but is shared in the object.
    order = list(range(238)) + [107, 108] + list(range(238, 262))
    order[107:111] = [109, 110, 107, 108]
    order[193:203] = list(range(196, 203)) + [193, 194, 195]
    check(set(order) == set(range(262)), "unmapped object instruction")
    index = {i.address: n for n, i in enumerate(a)}
    refs = references(obj, "running")
    edges, branches = [], []
    placed = bytearray(body)
    for n, i in enumerate(a):
        j = b[order[n]]
        check(i.size == j.size, "encoding size")
        if i.group(cs.CS_GRP_JUMP):
            dest = index[i.operands[0].imm]
            check(j.operands[0].imm == b[107 if dest == 107 else order[dest]].address, f"edge {n} -> {dest}, obj {order[n]} -> {j.operands[0].imm}")
            check(i.bytes[:i.imm_offset] == j.bytes[:j.imm_offset], "branch opcode")
            branches.append([n, dest, order[n], 107 if dest == 107 else order[dest]])
        elif i.mnemonic == "call" or "rip" in i.op_str:
            off = j.address + j.size - 4
            check(i.bytes[:-4] == j.bytes[:-4] and j.bytes[-4:] == bytes(4), "reference opcode")
            check((j.imm_size == 4 and j.imm_offset + 4 == j.size and j.mnemonic == "call")
                  or (j.modrm & 0xc7 == 5 and j.disp_offset + 4 == j.size), "operand")
            dest = i.address+i.size+struct.unpack("<i", i.bytes[-4:])[0]
            edges.append(dict(site=i.address, offset=off, **bind(image, obj, objects, dest, refs.pop(off))))
            struct.pack_into("<i", placed, off, dest - RUNNING - off - 4)
        else:
            check(i.bytes == j.bytes, "unexplained difference at " + hex(i.address))
    check(not refs, "unmatched relocations")
    machine = ref.machine_for(image, dict(enumerate(placed, RUNNING)))
    machine.memory.statics[COPY] = COPY
    counts, reached = running_cases(machine, RUNNING + b[order[index[0x2a81edb]]].address)
    return dict(target=DIGEST, start=RUNNING, end=END, calls=callers(image, RUNNING, CALLS),
                target_sha256=sha(target), object_sha256=sha(body), object_hex=body.hex(),
                target_bytes=len(target), object_bytes=len(body), qualified=False,
                raw_equal_positions=sum(x == y for x, y in zip(target, body)),
                instruction_map=order, references=edges, branches=branches,
                unwind=unwind(image, obj, frame, "running", a, b),
                static_cases=counts, object_instructions_reached=reached)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("objects", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    record = analyze(args.objects)
    data = (json.dumps(record, sort_keys=True, indent=2)+"\n").encode()
    path = HERE/"running.json"
    if args.generate:
        path.write_bytes(data)
    check(path.read_bytes() == data, path.name)
    print(path.name, sha(data))
    for key in ("target_bytes", "object_bytes", "raw_equal_positions", "static_cases",
                "object_instructions_reached"):
        print(key, record[key])
