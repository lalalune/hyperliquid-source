"""Follow both BTree insertion and value-cleanup edges of the #115 L1Map comparison."""
import argparse
from collections import defaultdict
from functools import lru_cache
import json
from pathlib import Path
import runpy
import struct

from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RDI, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PARENT = HERE.parent / "RE-001-node115-l1map-pairs"
PAIR = runpy.run_path(str(PARENT / "rebuild.py"))
PREV, LIFE, NAME, MD, only, require, sha, read_va, relocate = (
    PAIR[k] for k in ("PREV", "LIFE", "NAME", "MD", "only", "require", "sha", "read_va", "relocate"))
compare = PREV["compare"]
FILES = ("unlinked.bin", "placed.bin", "finite-code.bin")
# Existing insert_recursing windows reached through the same outer comparison
# on main at 6919e9454. They can supply shared code and data placements only.
WITNESSES = {
    0x1ca2ae0, 0x1ca8270, 0x1c90e40, 0x1c6d2c0, 0x1c70010, 0x1cb2dd0, 0x1ca49f0,
    0x1c95340, 0x1cb6e30, 0x1cb8750, 0x1c69900, 0x1c66760, 0x1c73210, 0x34bc6e0,
    0x34e8bb0, 0x34ca290, 0x34cbac0, 0x35004d0, 0x34e7ea0, 0x34b3920, 0x34d7c50,
    0x34cc660, 0x34ed490, 0x34e2b60, 0x350ab60, 0x4c37f80, 0x4c57580, 0x4c7ad40,
    0x4c588b0, 0x4c48b90, 0x4c85950, 0x4c7b8e0, 0x4c53680, 0x4c39ea0, 0x4c7ebf0,
    0x4c4d750, 0x4c460a0, 0x4c887c0,
}


def address(raw, va, field):
    pos = field["offset"]
    return va + pos + 4 + struct.unpack_from("<i", raw, pos)[0]


def signature(body, start, shift):
    """Compare cleanup control flow, calls and accesses through the argument."""
    ins = [i for i in MD.disasm(body, start) if i.mnemonic != "nop"]
    if not ins or ins[-1].address + ins[-1].size != start + len(body):
        return None
    ids = {i.address: n for n, i in enumerate(ins)}
    result, reads = [], []
    for i in ins:
        args = []
        for op in i.operands:
            if op.type == X86_OP_MEM:
                m = op.mem
                displacement = m.disp
                if m.base == X86_REG_RIP:
                    displacement += i.address + i.size
                if m.base == X86_REG_RDI:
                    displacement -= shift
                    reads.append(displacement)
                args.append(("mem", op.size, m.segment, m.base, m.index, m.scale, displacement))
            elif op.type == X86_OP_IMM and i.mnemonic.startswith("j"):
                args.append(("branch", ids[op.imm]) if op.imm in ids else ("external", op.imm))
            elif op.type == X86_OP_IMM:
                args.append(("imm", op.imm))
            else:
                args.append(("reg", op.reg))
        result.append((i.mnemonic, tuple(args)))
    return result if set(reads) == {0, 8, 16, 24} else None


def data_payload(obj, ref):
    """Read the compiler literal or Location with the referenced filename."""
    section = ref[2]
    raw = obj.section(section)
    require(ref[3] == 0, "data offset")
    fields = obj.rels(section)
    if not fields:
        require(raw.startswith(b"assertion failed:"), "literal")
        return raw, b""
    pos, kind, add, filename = only(fields)
    require((pos, kind, len(raw)) == (0, 1, 24) and not any(raw[:8]), "Location")
    n, line, column = struct.unpack_from("<QII", raw, 8)
    start = filename[3] + add
    path = obj.section(filename[2])[start:start+n]
    require(len(path) == n and line and column and b"/collections/btree/" in path, "filename")
    return raw, path


def objects(build):
    result = defaultdict(list)
    for p in sorted(build.glob("probe.probe.*.rcgu.o")):
        obj = NAME["Object"](p.read_bytes())
        for sym in obj.syms:
            if sym[1] == 2 and sym[2] and sym[4] and "16insert_recursing" in sym[0]:
                require(sym[3] == 0 and obj.symbol_bytes(sym) == obj.section(sym[2]), "whole method")
                result[sym[0].split(".llvm.")[0]].append((obj, sym))
    return result


def incoming(image, parent):
    """Keep all call sites, including duplicate calls to one specialization."""
    sites = defaultdict(list)
    groups = {}
    for entry in parent["entries"]:
        field = only(f for f in entry["fields"] if f["role"] == PAIR["TREE"])
        va = field["destination"]
        require(groups.setdefault(va, entry["witness"]) == entry["witness"], "shared caller cluster")
    for q in parent["records"]:
        if "5btree" not in q["symbol"]:
            continue
        start = q["start"]
        body = read_va(image, start, q["end"]-start)
        require(sha(body) == q["target_sha256"], "caller body")
        field = only(x for x in q["relocations"] if "16insert_recursing" in x["symbol"])
        require(field["kind"] == 4 and body[field["offset"]-1] == 0xe8, "direct call")
        drops = [x for x in q["relocations"] if x["kind"] == 4 and "drop_in_place" in x["symbol"]]
        site = dict(start=start, call=start+field["offset"]-1, symbol=field["symbol"], cluster=groups[start])
        if drops:
            require(len(drops) == 2 and all(body[f["offset"]-1] == 0xe8 for f in drops),
                    "cleanup calls")
            label = only({f["symbol"] for f in drops})
            target = address(body, start, field)
            local, outer = sorted((address(body, start, f) for f in drops), key=lambda x: abs(x-target))
            require(abs(local-target) < abs(outer-target) and abs(outer-start) < abs(local-start),
                    "separate copies of the value cleanup")
            site.update(value_drop=local, outer_drop=outer, source_symbol=label)
        sites[address(body, start, field)].append(site)
    return sites


def run(build, out):
    parent = PAIR["run"](build)
    NAME["verify_replay"](json.loads((PARENT / "linked-comparison.json").read_bytes()), parent)
    for filename in PAIR["ARCHIVES"]:
        require((build / filename).read_bytes() == (PARENT / filename).read_bytes(), filename)
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115")
    frames = {f["start"]: f for f in PREV["fde_extents"](image)[1] if f["section"] == ".text"}
    links = PREV["relative_relocations"](image)
    imports = LIFE["dynamic_symbols"](image)
    symbols = objects(build)
    sites = incoming(image, parent)
    require(len(sites) == 60 and sum(map(len, sites.values())) == 67 and WITNESSES <= sites.keys(),
            "BTree caller census")

    def body(a):
        return read_va(image, a, frames[a]["end"]-a)

    # The three independent sibling clusters came from the entry comparison.
    # Literal identities include the actual path bytes, line and column.
    bindings, witnesses = {}, []
    for a in sorted(WITNESSES):
        actual = body(a)
        for site in sites[a]:
            obj, sym = only(symbols[site["symbol"]])
            fields = PAIR["helper_fields"](obj, sym)
            source = obj.symbol_bytes(sym)
            if len(source) != len(actual) or not compare(source, actual, fields)["relocation_qualified"]:
                continue
            PAIR["profile"](image, frames[a], obj, sym, links)
            for field, (_, kind, _, ref) in zip(fields, obj.rels(sym[2]), strict=True):
                dest = address(actual, a, field)
                label = field["symbol"]
                if kind == 2:
                    raw, path = data_payload(obj, ref)
                    if path:
                        require(read_va(image, links[dest], len(path)) == path
                                and read_va(image, dest+8, 16) == raw[8:], "Location bytes")
                    else:
                        require(read_va(image, dest, len(raw)) == raw, "literal bytes")
                    key = (site["cluster"], raw, path)
                elif kind == 4:
                    if label != "_Unwind_Resume":
                        continue
                    LIFE["operand"](image, links, imports, obj, ref, "unwind", dest, kind)
                    key = label
                else:
                    require(kind == 9, "shared GOT field")
                    if label in ("memmove", "memcpy"):
                        require(imports[dest] == label, "copy import")
                    else:
                        require(links[dest] in frames, "internal GOT slot")
                    key = label
                require(bindings.setdefault(key, dest) == dest, "witness disagreement")
            witnesses.append(dict(start=a, caller=site["start"], target_sha256=sha(actual),
                                  source_sha256=sha(source)))
            break
        else:
            raise ValueError(f"no definition for witness {a:#x}")
    require(len(bindings) == 46, "shared operand count")

    @lru_cache(None)
    def tuple_signature(a):
        return signature(body(a), a, 24)

    def alternatives(base):
        expected = signature(body(base), base, 0)
        require(expected, "value cleanup")
        return sorted(a for a, frame in frames.items() if a not in sites and
                      0 < abs(a-base) <= 65536 and abs(frame["end"]-a-len(body(base))) <= 8
                      and tuple_signature(a) == expected)

    records, rejected = [], []
    original, placed, searched = bytearray(), bytearray(), bytearray()
    controls = 0
    for a, callers in sorted(sites.items()):
        for site in callers:
            obj, sym = only(symbols[site["symbol"]])
            raw = obj.symbol_bytes(sym)
            n = frames[a]["end"]-a
            fields = PAIR["helper_fields"](obj, sym)
            if len(raw) != n:
                rejected.append(dict(start=a, caller=site["start"], source_length=len(raw), target_length=n))
                continue
            if a in WITNESSES:
                continue
            # Bind the full set before consulting the recursion bytes.
            fixed, pending, candidates = [], [], []
            for field, (_, kind, _, ref) in zip(fields, obj.rels(sym[2]), strict=True):
                label = field["symbol"]
                if kind == 2:
                    dest = bindings[site["cluster"], *data_payload(obj, ref)]
                elif kind == 4 and "drop_in_place" in label:
                    if label == site["source_symbol"]:
                        dest = site["value_drop"]
                    else:
                        require("u20$20$u5d$$C$owner..l1..L1Map" in label, "20-byte key tuple")
                        candidates = alternatives(site["value_drop"])
                        require(candidates, "tuple cleanup")
                        if len(candidates) > 1:
                            pending.append(field)
                            continue
                        dest = only(candidates)
                else:
                    dest = bindings[label]
                fixed.append(dict(field, destination=dest))
            code = relocate(raw, a, fixed)
            actual = body(a)
            result = compare(code, actual, pending)
            if not result["relocation_qualified"]:
                rejected.append(dict(start=a, caller=site["start"], source_length=len(raw), target_length=n,
                                     offsets=compare(raw, actual, fields)["non_relocation_difference_offsets"]))
                continue
            require(result["raw_equal"] == (not pending), "unresolved fields")
            rec = dict(start=a, end=a+n, source_offset=len(placed), source_body_sha256=sha(code),
                       symbol=site["symbol"], parent=site["start"], compiler_sha256=sha(raw),
                       target_sha256=sha(actual), fields=fixed, relocations=pending, choices=candidates,
                       unlinked=compare(raw, actual, fields), placed=result,
                       unwind=PAIR["profile"](image, frames[a], obj, sym, links))
            if pending:
                unresolved = only(pending)
                winners = [(addr, trial) for addr in candidates
                           if (trial := relocate(code, a, [dict(unresolved, destination=addr)])) == actual]
                winner, trial = only(winners)
                rec.update(selected=winner, finite_offset=len(searched))
                searched.extend(trial)
            for field in fixed:
                wrong = bytearray(code)
                wrong[field["offset"]] ^= 8
                require(not compare(wrong, actual, pending)["relocation_qualified"], "operand control")
                controls += 1
            require(not compare(bytes([code[0]^1])+code[1:], actual, fields)["relocation_qualified"],
                    "opcode change")
            require(not compare(code, read_va(image, a+1, n), fields)["relocation_qualified"], "shift")
            original.extend(raw)
            placed.extend(code)
            records.append(rec)
    require(len(records) == len({q["start"] for q in records}) == 16 and len(rejected) == 7, "coverage")
    print(f"{len(sites)} distinct recursion targets, {len(witnesses)} disjoint witnesses, {len(rejected)} rejected definitions")
    print(f"{len(records)} new full FDEs, {len(placed)} bytes, {sum(q['placed']['raw_equal_bytes'] for q in records)} equal")
    print(f"{sum(not q['relocations'] for q in records)} direct predictions, {len(searched)} bytes in separate search")
    print(f"{controls} changed operands rejected")
    result = dict(target_sha256=sha(image), compiler=parent["compiler"], inputs=parent["inputs"],
                  parent_sha256=sha((PARENT / "linked-comparison.json").read_bytes()),
                  witnesses=witnesses, callers=[dict(target=a, sites=v) for a, v in sorted(sites.items())],
                  fixed={k: v for k, v in bindings.items() if isinstance(k, str)},
                  data=[dict(cluster=k[0], raw=k[1].hex(), path=k[2].decode(), destination=dest)
                        for k, dest in bindings.items() if isinstance(k, tuple)],
                  rejected=rejected, records=records, operand_controls=controls)
    for filename, data in zip(FILES, (original, placed, searched), strict=True):
        (out / filename).write_bytes(data)
    (out / "comparison.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    dest = parser.parse_args().build_dir.resolve()
    PAIR["build"](dest)
    result = run(dest, dest)
    NAME["verify_replay"](json.loads((HERE / "comparison.json").read_bytes()), result)
    for filename in FILES:
        require((dest / filename).read_bytes() == (HERE / filename).read_bytes(), filename)
    print("Compiler archives and comparison reproduced")
