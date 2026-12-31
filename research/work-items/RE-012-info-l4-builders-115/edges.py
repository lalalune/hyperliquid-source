"""RE-012 #3921. Bind L4 panic data and check cleanup twins without new credit."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
probe = runpy.run_path(str(HERE / "verify.py"))
prior, q, relocs = (probe[k] for k in ("prior", "q", "relocs"))
require = q["require"]
PATH_VA = 0x43A956
LOCATIONS = {0x642FBC0: (534, 47), 0x642E318: (161, 36)}


def data_object(objects, name, size):
    (obj, symbol), = [(obj, sym) for obj in objects
                      for sym in obj.get_section_by_name(".symtab").get_symbol_by_name(name) or []
                      if sym["st_shndx"] != "SHN_UNDEF"]
    sec = obj.get_section(symbol["st_shndx"])
    start = symbol["st_value"]
    require(symbol["st_info"]["type"] == "STT_OBJECT" and symbol["st_size"] == size, "data symbol")
    data = sec.data()[start:start+size]
    require(len(data) == size, "truncated object")
    return obj, sec, data


def routes(ops, sites, calls, start, third, merged, shift=0):
    """Walk the three non-diverging cleanup paths and check nested panics."""
    by_pc = {i.address: i for i in ops}
    side, row, vector, pair, resume = (calls[i] for i in
                                      ((-7, -6, -4, -3, -2) if merged else (-8, -6, -4, -3, -2)))
    landing = prior["base"]["landing"]

    def pad(call, expected):
        delta, action = landing(sites, call - start)
        require(delta and action == expected, "exception action")
        return start + delta

    panics = [pad(call, 1) for call in (side, row, vector, pair)]
    require(panics == [calls[-1] if merged else calls[-7], calls[-5], calls[-1], calls[-1]],
            "nested panic targets")
    results = []
    grow = -12 if merged else -13
    renderers = calls[3:grow-1]
    require(len(renderers) in (1, 2), "renderer count")
    for call in [calls[1], *renderers, calls[grow]]:
        pc = pad(call, 0)
        path = []
        for _ in range(16):
            i = by_pc[pc]
            if i.mnemonic == "jmp":
                pc = i.operands[0].imm
                continue
            if i.mnemonic == "call":
                path.append(pc)
                if pc == resume:
                    break
            else:
                require(i.mnemonic in ("lea", "mov"), "cleanup instruction")
                path.append(i.op_str)
            pc += i.size
        expected = ["rbx, rax"]
        if call == calls[1]:
            expected.extend([f"rdi, [rsp + {0x1b0 + shift:#x}]", side])
        else:
            if call == calls[grow]:
                expected.extend([f"rdi, [rsp + {0xf8 + shift:#x}]", row])
            expected.extend([f"rdi, [rsp + {third:#x}]", vector, f"rdi, [rsp + {0x90 + shift:#x}]", pair])
        expected.extend(["rdi, rbx", resume])
        require(path == expected, f"cleanup sequence {path} != {expected}")
        results.append(dict(call=call, landing=pad(call, 0), path=path))
    return dict(paths=results, nested=panics)


def bind(raw, pointer):
    require(len(raw) == 24 and raw[:8] == bytes(8), "Location placeholder")
    return struct.pack("<Q", pointer) + raw[8:]


def split_comparison(node, build, va, name, raw, src, refs, orig, roles, info, calls):
    """Relocate the full equal-sized body or the common cleanup region only."""
    perp = va == probe["PERP"]
    target = node.code(va)
    require(len(raw) == (2260 if perp else 2202) and len(orig) == len(calls), "split extents")
    wrong = probe["compiled"](build / "wrong", name, True, True)[0]
    changed = [i for i, (a, b) in enumerate(zip(raw, wrong, strict=True)) if a != b]
    require(changed == ([0x6ff] if perp else []) and all(wrong[i] == 1 for i in changed), "tag control")
    if perp:
        require(orig == [a-va for a in calls], "call offsets")
        probe["dispatch"](src, [0x6fd], roles["6normal"], roles["6active"])
        require(raw[0x6e2:0x706] == target[0x6e2:0x706], "key copy and tag")
    require(info["source_sites"][6:] == [
        [start+len(raw)-len(target), length, pad+len(raw)-len(target) if pad else pad, action]
        for start, length, pad, action in node.sites(va)[0][6:]
    ], "cleanup LSDA relationships")
    start = 0 if perp else orig[-12]-7
    base = va if perp else list(calls)[-12]-7
    require(perp or (start, base) == (0x7fe, 0x23dcce1), "cleanup boundary")
    dests = dict(zip(orig, calls.values(), strict=True))
    locations = iter(list(LOCATIONS)*2)
    frame = bytearray(raw[start:])
    fields = []
    for off, kind, symbol, addend in refs:
        if kind == 2:
            dest = next(locations)
        else:
            dest = dests[off-(1 if kind == 4 else 2)]
        if off < start:
            continue
        pos = off-start
        require(addend == -4 and frame[pos:pos+4] == bytes(4), "relocation field")
        value = dest+addend-base-pos
        struct.pack_into("<i", frame, pos, value)
        fields.append([off, dest])
    expected = target[base-va:]
    def differences(buf):
        return [i for i, (x, y) in enumerate(zip(buf, expected, strict=True)) if x != y]
    residual = differences(frame)
    require(len(fields) == (23 if perp else 16), "placement count")
    require(frame[-156:] == target[-156:], "cleanup bytes")
    if perp:
        require((residual[0], residual[-1], len(residual)) == (187, 1997, 713), "residual span")
    else:
        require(len(frame) == 156 and not residual, "spot suffix")
    for off, dest in fields:
        altered = frame.copy()
        struct.pack_into("<i", altered, off-start, dest+1-4-base-(off-start))
        require(differences(altered) != residual, "missed destination shift")
    equal = len(frame)-len(differences(raw[start:]))
    print(name, "split", len(raw), "bytes,", len(orig), "calls,", equal, "raw equal of", len(frame),
          len(fields), "placements,", len(residual), "residual, 156/156 cleanup, unmatched body")
    return dict(raw=raw.hex(), layout=probe["layout"](src), relocations=refs, wrong_sha256=q["sha"](wrong),
                control_offsets=changed, unwind=info, start=start, va=hex(base), fields=fields,
                placed=frame.hex(), residual=residual, raw_equal=equal)


def panic_data(node, build, split=False):
    mode = "split" if split else "main"
    objects = [ELFFile(io.BytesIO(f.read_bytes())) for f in sorted((build / mode).glob("*.o"))]
    rela = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn")
    fields = [(a, k, v) for a, k, v in struct.iter_unpack("<QQq", rela.data())
              if a in LOCATIONS or a == 0x64DF830]
    require(sorted(fields) == sorted([(a, 8, PATH_VA) for a in LOCATIONS] +
                                     [(0x64DF830, 8, 0x1680C10)]), "dynamic bindings")
    path = node.read(PATH_VA, 96, ".rodata")
    locations, users, paths = {}, [], {}
    for va, name, _, _ in probe["ROOTS"]:
        raw, src, refs, obj, orig, roles = probe["compiled"](build / mode, name, split, split)
        ops, calls, sites = probe["targets"](node, va)
        info = probe["unwind"](node, va, obj, name, orig, split)
        third = 0x48 if name == "spot" else 0x40
        paths[name] = dict(target=routes(ops, sites, list(calls), va, third, False),
                           source=routes(src, info["source_sites"], orig, 0, third if split else 0x38,
                                         not split, 0 if split or name == "spot" else 16))
        if split:
            paths[name]["comparison"] = split_comparison(node, build, va, name, raw, src, refs, orig,
                                                        roles, info, calls)
        sites = [i for i in ops if i.mnemonic == "lea" and i.op_str.startswith("rdi, [rip + ")]
        operands = [r for r in refs if r[1] == 2]
        require(len(sites) == 4, "four panic sites")
        for i, ref, addr in zip(sites, operands, list(LOCATIONS)*2, strict=True):
            offset, _, symbol, addend = ref
            pc = i.address + i.size
            require(pc + i.operands[1].mem.disp == addr and calls[pc] == 0x64DF830, "unwrap reference")
            lea, = [ins for ins in src if ins.address + 3 == offset]
            require(addend == -4 and (lea.mnemonic, lea.op_str) == ("lea", "rdi, [rip]")
                    and offset + 4 in orig, "object Location operand")
            obj, sec, raw = data_object(objects, symbol, 24)
            (rel,) = relocs(obj, sec.name)
            require(rel[:2] == (0, 1) and rel[3] == 0 and raw[:8] == bytes(8), "absolute path relocation")
            _, _, string = data_object(objects, rel[2], 96)
            require(string == path and path[-1:] == b"\0", "path storage")
            dest = node.read(addr, 24, ".data.rel.ro")
            bound = bind(raw, PATH_VA + rel[3])
            target = bind(dest, dict((a, v) for a, _, v in fields)[addr])
            require(bound == target and struct.unpack("<QII", dest[8:]) == (95, *LOCATIONS[addr]),
                    "Location mismatch")
            if hex(addr) not in locations:
                for j in range(24):
                    changed = bytearray(raw)
                    changed[j] ^= 1
                    try:
                        placed = bind(changed, PATH_VA)
                    except ValueError:
                        require(j < 8, "unexpected placeholder failure")
                    else:
                        require(placed != target, "accepted corrupt Location")
                require(bind(raw, PATH_VA+1) != target, "wrong path accepted")
            record = dict(symbol=symbol, pointer=rel[:4], raw=raw.hex(), placed=bound.hex())
            require(locations.setdefault(hex(addr), record) == record, "shared records")
            users.append(dict(builder=name, field=offset, lea=hex(i.address), address=hex(addr)))
    print(len(users), "unwrap sites,", len(locations), "shared Locations, path", path[:-1].decode())
    print("48 corrupt records and two shifted path bindings rejected")
    return dict(path=path.hex(), dynamic=fields, locations=locations, users=users, cleanup=paths)


def cleanup(node, build):
    objects, (owner, pair) = prior["lookup"](build / "2")
    refs = list(relocs(owner, pair.name))
    vector = objects[refs[6][2].removeprefix(".text.")]
    row = objects[refs[0][2]]
    item, free, resume, panic = (prior[k] for k in ("item", "free", "resume", "panic"))
    results = []
    for (obj, sec), twins, length, plan in [
        (vector, (0x2314E30, 0x243ACD0), 194, [item, free]*2 + [resume, panic]),
        (row, (0x2437740, 0x230AF10), 297, [free, free, item]*2 + [resume, free, free, resume, panic]),
    ]:
        for va in twins:
            record = prior["base"]["compare"](node, obj, sec, va, (length, sec.name, plan))
            record["exceptions"] = prior["dex"]["exact_frame"](node, obj, sec, va)
            results.append(record)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("sides", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = q["Image"](q["NODE"])
    report = dict(sha256=q["SHA"], panic=panic_data(image, args.snapshot),
                  split=panic_data(image, args.snapshot, True), uncredited=cleanup(image, args.sides))
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    record = HERE / "edges.json"
    if args.write:
        record.write_text(text)
    require(record.read_text() == text, "edge record drift")
