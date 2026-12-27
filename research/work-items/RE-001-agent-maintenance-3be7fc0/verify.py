"""Static #115 comparison for the agent maintenance caller and linked helpers."""
import argparse
import importlib.util
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "family", HERE.parent / "RE-001-agent-retain-family/census.py")
family = importlib.util.module_from_spec(spec)
spec.loader.exec_module(family)
from byte_progress import compare, digest, require

Image, dest = family.Image, family.dest
primary = family.parent.primary
START, SIZE = 0x3be7fc0, 1684
PLT = 0x63f0a50
NAMES = {
    **dict.fromkeys(family.PATHS, "15retain_in_order17"),
    0x3900d60: "6insert17", 0x39052e0: "10dying_next17", 0x39094e0: "10dying_next17",
    0x4717440: "4hash17", 0x3ee64f0: "4find17", 0x3ec7f10: "13insert_unique17",
    0x3933940: "4drop17", 0x3935f50: "4drop17", PLT: "_Unwind_Resume",
    0x370cdc0: "12insert_entry17", 0x45927a0: "13DefaultHasher",
}
GOT = {**primary.HELPERS, 0x64e1890: 0x63efe40, 0x64df620: 0x1680cbf, 0x64df520: 0x1681da0, 0x64df848: 0x1681e40}
ROLES = {0x64e0f70: "21duration_from_seconds17", 0x64e0f78: "overflowing_add_signed",
         0x64e0aa0: "8add_days17", 0x64df4c0: "panic_in_cleanup", 0x64e1890: "round",
         0x64df620: "panic_bounds_check", 0x64df520: "panic_const_add_overflow",
         0x64df848: "panic_const_sub_overflow"}
TABLES = {0x46bcaa: 401, 0x46be3b: 400, 0x4599a0: 8, 0x459090: 8,
          0x459360: 8, 0x458d58: 8, 0x4559c0: 16, 0x450e60: 16}
CHILDREN = [0x3900d60, 0x4717440, 0x3ee64f0, 0x3933940, 0x3935f50,
            0x162a9a0, 0x16290d0, 0x45927a0, 0x15ed960, 0x63efe40]
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def references(body, base):
    refs = []
    end = base
    for ins in MD.disasm(body, base):
        end = ins.address + ins.size
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                # Capstone 5.0.7 reports disp_size=2 on some 66-prefixed
                # SSE loads. Check ModRM, the four bytes and decoded value.
                offset, size = ins.disp_offset, 4
                require(ins.modrm & 0xc7 == 5 and offset+4 == ins.size and
                        struct.unpack_from("<i", ins.bytes, offset)[0] == op.mem.disp, "RIP disp32")
            elif op.type == X86_OP_IMM and ins.mnemonic == "call":
                offset, size = ins.imm_offset, ins.imm_size
            else:
                continue
            require(size == 4 and offset+4 == ins.size, "operand")
            pos = ins.address - base + offset
            refs.append((pos, dest(body, base, pos), ins.mnemonic))
    require(end == base + len(body), "truncated disassembly")
    return refs


def frame(img, base):
    f = img.extent(base, SIZE)
    lsda = img.read(f["lsda"], 96)
    require(lsda[:5] == bytes.fromhex("ff9b5d0159"), "LSDA layout")
    f["lsda_hex"] = lsda.hex()
    cie = bytes.fromhex(f["cie_hex"])
    f["personality_slot"] = dest(cie, f["cie"], 19) - 4
    f["personality"] = img.relative[f["personality_slot"]]
    return f


def location(img, va):
    length, line, col = struct.unpack("<QII", img.read(va+8, 16))
    require(0 < length < 256, "path length")
    path = img.read(img.relative[va], length).decode()
    for dep in ("indexmap", "hashbrown", "chrono"):
        if "/" + dep in path:
            return [dep + "/src/" + path.split("/src/")[-1], line, col]
    raise ValueError(path)


def check_edges(body, base, fields, side):
    require(len(body) == SIZE, "caller extent")
    for r in fields:
        off = r[side+"_offset"]
        require(dest(body, base, off) == r[side+"_va"], "redirected reference")


def controls(body, base, fields, side):
    check_edges(body, base, fields, side)
    bad = [body[:-1], body + b"\0"]
    for r in fields:
        data = bytearray(body)
        data[r[side+"_offset"]] ^= 1
        bad.append(data)
    for data in bad:
        try:
            check_edges(data, base, fields, side)
        except ValueError:
            continue
        raise ValueError("missed corruption")
    return len(bad)


def local_writer(img, symbols, sym, kind, add, y):
    require(kind == 4 and sym["st_info"]["type"] == "STT_SECTION"
            and img.elf.get_section(sym["st_shndx"]).name == ".text"
            and sym["st_value"] + add + 4 == y, "local writer relocation")
    writer, = [f for f in symbols.iter_symbols() if f["st_value"] == y
               and f["st_info"]["type"] == "STT_FUNC" and f["st_shndx"] == sym["st_shndx"]]
    require(NAMES[0x45927a0] in writer.name and writer.name.endswith("5write")
            and writer["st_size"] == 471, "local writer")
    return writer


def analyse(node, path, *, exact_unwind=False):
    records, _, text = family.analyse(node, path)
    img = Image(path)
    symbols = img.elf.get_section_by_name(".symtab")
    rels = {r["r_offset"]: r for r in img.elf.get_section_by_name(".rela.text").iter_relocations()}
    fn, = [s for s in symbols.iter_symbols() if "8maintain17" in s.name]
    require(fn["st_size"] == SIZE and fn["st_info"]["type"] == "STT_FUNC", "caller symbol")
    lengths = {f["start"]: f["end"]-f["start"] for f in node.fdes}
    source = {r["start"]: r["source_fde"]["start"] for r in records}
    source[START] = fn["st_value"]
    sizes = {START: SIZE}
    mapped = {}

    def bind(x, y, n):
        require(source.setdefault(x, y) == y and sizes.setdefault(x, n) == n, "function binding")

    def edges(a, b, target, compiled):
        ts, cs = references(a, target), references(b, compiled)
        offsets = sorted(k-compiled for k in rels if compiled <= k < compiled+len(b))
        require(offsets == [e[0] for e in cs], "missing or surplus relocation")
        rows = []
        for (t, x, op), (o, y, mnemonic) in zip(ts, cs, strict=True):
            require(op == mnemonic and mapped.setdefault(x, y) == y, "reference order")
            rel = rels[compiled+o]
            sym = symbols.get_symbol(rel["r_info_sym"])
            kind, add = rel["r_info_type"], rel["r_addend"]
            row = dict(offset=o, width=4, type=kind, addend=add, symbol=sym.name,
                       target_offset=t, source_offset=o, target_va=x, source_va=y)
            if x == 0x45927a0 and sym["st_info"]["type"] == "STT_SECTION":
                # ThinLTO can emit the write call against .text + an addend.
                require((target, t, o, op) == (0x4717440, 117, 117, "call"), "writer site")
                writer = local_writer(img, symbols, sym, kind, add, y)
                row.update(section_va=sym["st_value"], local=writer.name)
                bind(x, y, writer["st_size"])
            elif x in NAMES:
                require(kind == 4 and add == -4 and NAMES[x] in sym.name, "direct call")
                if x == PLT:
                    primary.resume(node, x)
                    primary.resume(img, y)
                else:
                    require(sym["st_value"] == y, "symbol address")
                    bind(x, y, sym["st_size"])
            elif x in GOT or x == 0x64dfb50:
                require(kind == 9 and add == -4, "GOT relocation")
                if x == 0x64dfb50:
                    family.parent.imported(node, x, "memcmp")
                    family.parent.imported(img, y, "memcmp")
                    require(sym.name == "memcmp", "import")
                else:
                    require(node.relative[x] == GOT[x] and img.relative[y] == sym["st_value"]
                            and ROLES[x] in sym.name, "GOT binding")
                    bind(GOT[x], img.relative[y], sym["st_size"])
            else:
                require(kind == 2 and sym["st_value"]+add+4 == y, "data relocation")
                if x in primary.LITERALS or x in TABLES:
                    n = TABLES[x] if x in TABLES else len(primary.LITERALS[x])
                    data = node.read(x, n)
                    require(data == img.read(y, n) == primary.LITERALS.get(x, data), "constant")
                    row.update(data_size=n, data_sha256=digest(data))
                else:
                    row["location"] = location(node, x)
                    require(row["location"] == location(img, y), "panic location")
                    if x == 0x6493b60:
                        require(row["location"] == ["indexmap/src/map/core/entry.rs", 202, 26], "bounds")
            rows.append(row)
        return rows

    a, b = node.read(START, SIZE), img.read(source[START], SIZE)
    fields = edges(a, b, START, source[START])
    require(len(fields) == 31, "caller references")
    summary = compare(b, a, [])
    require(not summary["raw_equal"], "reassess parent")
    result = dict(text_sha256=text, symbol=fn.name, target_fde=frame(node, START),
                  source_fde=frame(img, source[START]), raw_equal_bytes=summary["raw_equal_bytes"],
                  raw_difference_offsets=summary["raw_difference_offsets"],
                  target_hash=digest(a), source_hash=digest(b), references=fields,
                  rejected=controls(a, START, fields, "target") +
                  controls(b, source[START], fields, "source"))
    t, p = result["target_fde"], result["source_fde"]
    if exact_unwind:
        require(t["fde_hex"][42:] == p["fde_hex"][42:] and t["lsda_hex"] == p["lsda_hex"],
                "exact CFA and LSDA")
    else:
        require(bytes.fromhex(t["fde_hex"])[21:] + bytes(4) == bytes.fromhex(p["fde_hex"])[21:],
                "CFA program or trailing nops")
        require(t["lsda_hex"] != p["lsda_hex"], "reassess exception table")
    result["retains"] = [
        dict(start=r["start"], linked=r["source_fde"]["start"], comparison=r["comparison"],
             loop=r["nested"]["start"], loop_comparison=r["nested"]["comparison"])
        for r in records if r["start"] in mapped]
    require(len(result["retains"]) == 4, "caller retain count")
    helpers = []
    for x in CHILDREN:
        y, n = source[x], lengths[x]
        require(n == sizes[x], "helper size")
        target, compiled = node.read(x, n), img.read(y, n)
        rows = edges(target, compiled, x, y)
        require(all(r["offset"] == r["target_offset"] for r in rows), "unaligned")
        metrics = compare(compiled, target, rows)
        require(metrics["relocation_qualified"], f"helper drift at {x:x}")
        for i in range(n):
            altered = bytearray(compiled)
            altered[i] ^= 1
            if compare(altered, target, rows)["relocation_qualified"]:
                require(any(dest(altered, y, r["offset"]) != r["source_va"] for r in rows),
                        "missed helper mutation")
        helpers.append(dict(start=x, linked=y, rejected=n, relocations=rows, comparison=metrics,
                            target_hash=digest(target), compiled_hex=compiled.hex()))
    result["helpers"] = helpers
    result["iterator_mismatches"] = []
    for x in (0x39052e0, 0x39094e0):
        n, y = lengths[x], source[x]
        require(n == sizes[x] == 938, "iterator extent")
        target, compiled = node.read(x, n), img.read(y, n)
        result["iterator_mismatches"].append(dict(
            start=x, linked=y, target_hash=digest(target), compiled_hex=compiled.hex(),
            raw_equal_bytes=compare(compiled, target, [])["raw_equal_bytes"],
            target_refs=references(target, x), source_refs=references(compiled, y)))
    require(len(set(mapped.values())) == len(mapped), "reference alias")
    require(len(set(source.values())) == len(source), "function alias")
    result["functions"] = []
    for x, n in sorted(sizes.items()):
        y = source[x]
        f, = [f for f in img.fdes if f["start"] == y and f["end"] == y+n]
        result["functions"].append(dict(start=x, target_size=lengths[x], source_size=n,
                                        linked=y, source_fde=f["fde"]))
    return result, b


EXPECTED_OFFLINE_LOG_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 two builds 839b3f481cbc3a87ae0af7b6dc864214598e4c95557bc3b6ad5c5a35e2cea0de', '0x3be7fc0 raw 675 / 1684 no mask, unmatched 31 references 66 rejected controls', '0x3ed3100 665 / 745 raw 665 / 665 outside fields', '0x3ed33f0 651 / 729 raw 649 / 649 outside fields', '0x3ed36d0 667 / 745 raw 665 / 665 outside fields', '0x3ed39c0 671 / 745 raw 665 / 665 outside fields', '0x3900d60 381 / 389 raw 381 / 381 outside fields', '0x4717440 359 / 363 raw 359 / 359 outside fields', '0x3ee64f0 268 / 300 raw 268 / 268 outside fields', '0x3933940 136 / 139 raw 135 / 135 outside fields', '0x3935f50 136 / 139 raw 135 / 135 outside fields', '0x162a9a0 306 / 354 raw 306 / 306 outside fields', '0x16290d0 508 / 556 raw 508 / 508 outside fields', '0x45927a0 471 / 471 raw 471 / 471 outside fields', '0x15ed960 521 / 545 raw 521 / 521 outside fields', '0x63efe40 105 / 113 raw 105 / 105 outside fields', '18 distinct linked helpers and loops 8531 / 9097 raw 8513 non-field 146 fields', '3369 linked helper mutations rejected', '0x39052e0 138 / 938 raw, unmatched', '0x39094e0 142 / 938 raw, unmatched', '0x3ec7f10 extent mismatch 1029 1030']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == family.SHA, "target digest")
    call = node.read(0x2be4149, 6)
    require(call[:2] == bytes.fromhex("ff15") and dest(call, 0x2be4149, 2) == 0x64e7908
            and node.relative[0x64e7908] == START, "caller")
    one, two = [analyse(node, args.directory / d / "release/pending_prune")
                for d in ("first", "second")]
    require(one == two, "build drift")
    doc, body = one
    doc.update(target_sha256=family.SHA, caller_hex=call.hex())
    print(family.SHA, "two builds", doc["text_sha256"])
    print(hex(START), "raw", doc["raw_equal_bytes"], "/", SIZE, "no mask, unmatched",
          len(doc["references"]), "references", doc["rejected"], "rejected controls")
    for r in doc["retains"] + doc["helpers"]:
        m = r["comparison"]
        print(hex(r["start"]), m["raw_equal_bytes"], "/", m["bytes"], "raw",
              m["equal_non_relocation_bytes"], "/", m["non_relocation_bytes"], "outside fields")
    metrics = [r["comparison"] for r in doc["retains"] + doc["helpers"]]
    metrics += [r["loop_comparison"] for r in doc["retains"]]
    print(len(metrics), "distinct linked helpers and loops",
          sum(m["raw_equal_bytes"] for m in metrics), "/", sum(m["bytes"] for m in metrics), "raw",
          sum(m["non_relocation_bytes"] for m in metrics), "non-field",
          sum(m["relocation_bytes"] for m in metrics)//4, "fields")
    print(sum(h["rejected"] for h in doc["helpers"]), "linked helper mutations rejected")
    for f in doc["iterator_mismatches"]:
        print(hex(f["start"]), f["raw_equal_bytes"], "/ 938 raw, unmatched")
    for f in doc["functions"]:
        if f["source_size"] != f["target_size"]:
            print(hex(f["start"]), "extent mismatch", f["source_size"], f["target_size"])
    for name, data in [("body.bin", body), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "record drift")


if __name__ == "__main__":
    main()
