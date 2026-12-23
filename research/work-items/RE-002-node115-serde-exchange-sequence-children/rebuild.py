"""Test the 59 ordered Exchange element calls against both #115 byte visitors."""
import argparse
import csv
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FIELDS = "RE-008-fam-a-order-decoders/state-fields/fields.tsv"
FIELDS_SHA = "0e337bbb37a8957a47c8301a6cefd64ed30289736c3595ecdb7f6bb87d29278f"
PARENTS = (0x185F330, 0x2FE66B0)
DE = "serde_core::de::"
ITER = "core::iter::adapters::copied::Copied<core::slice::iter::Iter<u8>>"
STREAM = f"{DE}value::SeqDeserializer<{ITER}, rmp_serde::decode::Error>"
PARENT = (f"<<fam_a_decode::exchange::Exchange as {DE}Deserialize>::deserialize::__Visitor "
          f"as {DE}Visitor>::visit_seq::<&mut {STREAM}>")
SEED = f"<{STREAM} as {DE}SeqAccess>::next_element_seed::<core::marker::PhantomData<"
BYTE = f" as {DE}Deserialize>::deserialize::<{DE}value::U8Deserializer<rmp_serde::decode::Error>>"
TRIALS = {
    "prior": ("core::option::Option<f64>", "fam_a_decode::exchange::HyperEvmStandIn",
              "core::option::Option<bool>"),
    "layout": ("core::option::Option<fam_a_decode::Ntl>", "fam_a_decode::exchange::HyperEvmStandIn",
               "core::option::Option<fam_a_decode::User>"),
    "decoder": ("core::option::Option<fam_a_decode::Ntl>", "alt_evm_decode::node::HyperEvm",
               "core::option::Option<fam_a_decode::User>"),
    "direct": ("core::option::Option<fam_a_decode::Ntl>", "alt_evm_decode::node::HyperEvm",
               "core::option::Option<fam_a_decode::User>"),
    "unsigned": ("core::option::Option<u64>", "alt_evm_decode::node::HyperEvm",
                 "core::option::Option<fam_a_decode::Address>"),
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def pretty(symbol):
    name = subprocess.check_output(["c++filt", "-s", "rust", symbol], text=True).strip()
    return re.sub(r"\[[0-9a-f]+\]", "", re.sub(r"\.llvm\.\d+$", "", name))


def extract(parser, folder):
    """Read whole symbols and their ELF relocations. No target input is used in selection."""
    by_name = defaultdict(list)
    for path in sorted(folder.glob("*.rcgu.o")):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        obj = parser["Object"](raw)
        for sym in obj.syms:
            symbol, kind, section, start, size = sym
            if kind != 2 or start or not size:
                continue
            body = obj.symbol_bytes(sym)
            if body != obj.section(section):
                continue
            links = sorted((pos, k, add, parser["name"](obj, other))
                           for pos, k, add, other in obj.rels(section))
            by_name[symbol].append((body, links))
    if folder.name == "direct":
        name, = [s for s in by_name if "read_exchange" in s and pretty(s) == "ex::read_exchange"]
    else:
        name, = [s for s in by_name if "Exchange" in s and "visit_seq" in s and pretty(s) == PARENT]
    (body, links), = by_name[name]
    edges = [(pos, k, add, s) for pos, k, add, s in links
             if "U8Deserializer" in s or "next_element_seed" in s]
    require(len(edges) == 59, "field count")
    children = []
    for i, (pos, kind, add, symbol) in enumerate(edges):
        label = pretty(symbol)
        if i < 6:
            require(label.startswith("<") and label.endswith(BYTE), f"byte deserializer {i}")
            field_type = label[1:-len(BYTE)]
        else:
            require(label.startswith(SEED) and label.endswith(">>"), f"element seed {i}")
            field_type = label[len(SEED):-2]
        require((kind, add, body[pos-1:pos+4]) == (4, -4, b"\xe8" + bytes(4)), f"call {i}")
        candidates = by_name[symbol]
        require(len(candidates) == 1, (symbol, len(candidates)))
        code, refs = candidates[0]
        fields = []
        for off, k, a, _ in refs:
            require(k in (2, 4, 9) and a == -4 and code[off:off+4] == bytes(4), (i, off, k, a))
            fields.append(dict(offset=off, kind=k, addend=a, width=4))
        children.append((field_type, pos-1, code, fields))
    require(children[8][0] == "fam_a_decode::bridge::Bridge2" and
            children[58][0] == "fam_a_decode::misc::ExchangeMisc", "record types")
    return body, links, children


def stores(body):
    """The sequence result and the compact in-memory input have different offsets."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    instructions = list(md.disasm(body, 0))
    require(sum(x.size for x in instructions) == len(body), "incomplete disassembly")
    def unique(op, operands):
        i, = [j for j, x in enumerate(instructions) if x.mnemonic == op and x.op_str.startswith(operands)]
        return i

    evm = unique("lea", "rdi, [rbx + 0x1108]")
    require(instructions[evm+2].mnemonic == "mov" and instructions[evm+2].op_str == "edx, 0xbb8"
            and instructions[evm+3].mnemonic == "call", "HyperEvm copy")
    landmarks = {
        "evm_destination": evm,
        "evm_length": evm+2,
        "account_value": unique("movups", "xmmword ptr [rbx + 0x10f8]"),
        "pmi_discriminant": unique("mov", "byte ptr [rbx + 0x2790]"),
        "pmi_16": unique("movups", "xmmword ptr [rbx + 0x2791]"),
        "pmi_4": unique("mov", "dword ptr [rbx + 0x27a1]"),
    }
    return {key: instructions[i].address for key, i in landmarks.items()}


def run(root, objects):
    sys.path.insert(0, str(root / "tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents

    base = root / "research/work-items"
    parser = runpy.run_path(str(base / "RE-001-node115-lock-name/rebuild.py"))
    source = (base / FIELDS).read_bytes()
    require(digest(source) == FIELDS_SHA, "Exchange element table changed")
    records = [r for r in csv.DictReader(source.decode().splitlines(), delimiter="\t")
               if r["struct"] == "Exchange"]
    require([int(r["index"]) for r in records] == list(range(59)), "Exchange indices")
    image = (root / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "node #115")
    text, = [s for s in sections(image) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    frames = {f["start"]: f["end"] for f in fde_extents(image)[1] if f["section"] == ".text"}

    def native(pc):
        require(pc in frames, f"missing code FDE {pc:#x}")
        return image[pc+shift:frames[pc]+shift]

    sites, pcs = [], []
    for parent in PARENTS:
        body = native(parent)
        require(len(body) == 15510, "parent extent")
        addresses = []
        for row in records:
            offset = int(row["call_site"], 16) - PARENTS[1]
            require(0 <= offset <= len(body)-5 and body[offset] == 0xe8, "direct parent call")
            target = parent + offset + 5 + struct.unpack_from("<i", body, offset + 1)[0]
            if parent == PARENTS[1]:
                require(target == int(row["decoder"], 16), "upper decoder")
            require(len(native(target)) == int(row["decoder_size"], 16), "callee extent")
            addresses.append(target)
        pcs.append(addresses)
        sites.append(dict(start=parent, end=frames[parent], sha256=digest(body), stores=stores(body)))
    result = dict(target_sha256=TARGET, parents=sites, visitor=PARENT, variants={})
    saved, offsets = bytearray(), {}

    def keep(code):
        if code not in offsets:
            offsets[code] = len(saved)
            saved.extend(code)
        return dict(offset=offsets[code], size=len(code), sha256=digest(code))

    indexed, parents = {}, {}
    for trial, types in TRIALS.items():
        parent, links, rows = extract(parser, objects / trial)
        require(tuple(rows[i][0] for i in (26, 31, 54)) == types, "field trials")
        require(len(parent) != len(native(PARENTS[1])), "recheck full parent")
        parents[trial] = parent
        require(len(parent) == (15350 if trial == "prior" else 15430), "changed parent extent")
        layout = {} if trial == "prior" else stores(parent)
        first_literal = []
        require(all(k in (2, 4, 9) and parent[p:p+4] == bytes(4)
                    and (a == -4 or ((p, k, a) == (11527, 2, 12) and name.startswith(".data.rel.ro.")))
                    for p, k, a, name in links), "unaligned parent field")
        omitted = {p+i for p, k, a, _ in links for i in range(4)}
        for addr in PARENTS:
            target = native(addr)
            first_literal.append(next(i for i in range(len(parent)) if i not in omitted and parent[i] != target[i]))
        misses, comparisons, seen = [], [], {}
        flips = omissions = 0
        for i, (row, compiler) in enumerate(zip(records, rows, strict=True)):
            field_type, pos, code, refs = compiler
            expected_offset = int(row["call_site"], 16) - PARENTS[1]
            item = dict(index=i, field=row["field"], field_type=field_type,
                        compiler_call_offset=pos, native_call_offset=expected_offset,
                        source=keep(code), relocations=refs, callees=[])
            for addresses in pcs:
                pc = addresses[i]
                body = native(pc)
                target = dict(start=pc, end=frames[pc], sha256=digest(body))
                if len(body) != len(code):
                    misses.append((i, len(code), len(body)))
                    target["comparison"] = None
                else:
                    check = compare(code, body, refs)
                    require(check["relocation_qualified"], (i, pc, check))
                    target["comparison"] = check
                    if pc in seen:
                        require(seen[pc] == (check, code), "inconsistent duplicate")
                    else:
                        seen[pc] = (check, code)
                        skip = {k for r in refs for k in range(r["offset"], r["offset"]+4)}
                        for k in set(range(len(code))) - skip:
                            bad = bytearray(code)
                            bad[k] ^= 1
                            require(not compare(bytes(bad), body, refs)["relocation_qualified"], "bit flip")
                            flips += 1
                        for index in range(len(refs)):
                            wrong = refs[:index] + refs[index+1:]
                            require(not compare(code, body, wrong)["relocation_qualified"], "missing field")
                            omissions += 1
                item["callees"].append(target)
            comparisons.append(item)
        expected = [(26, 161, 150), (31, 207, 177), (54, 143, 153)] if trial == "prior" else []
        require(misses == [e for e in expected for _ in PARENTS], ("extent failures", misses))
        for lhs, rhs in ((8, 58), (58, 8)):
            _, _, other, refs = rows[lhs]
            for addresses in pcs:
                require(not compare(other, native(addresses[rhs]), refs)["relocation_qualified"],
                        "crossed record sizes")
        summary = dict(sites=118, qualified_sites=118-len(misses), unique_qualified=len(seen),
                       bytes=sum(c["bytes"] for c, _ in seen.values()),
                       equal=sum(c["raw_equal_bytes"] for c, _ in seen.values()),
                       direct=sum(c["raw_equal"] for c, _ in seen.values()),
                       literal_flips=flips, omitted_fields=omissions)
        result["variants"][trial] = dict(visitor_source=keep(parent),
                                          visitor_fields=[(p, k, a) for p, k, a, _ in links],
                                          first_fixed_mismatch=first_literal, stores=layout,
                                          unaligned=misses, records=comparisons, totals=summary)
        indexed[trial] = [row[2] for row in rows]
        print(trial, "visitor", len(parent), "/", 15510, "first fixed miss", first_literal, summary, "misses", expected)
    require(indexed["layout"] == indexed["decoder"] == indexed["unsigned"] == indexed["direct"],
            "competing types differ")
    require(parents["layout"] == parents["decoder"] == parents["unsigned"], "visitor variants")
    require(parents["direct"] != parents["decoder"], "internal vs indirect ABI control")
    print("The four current layouts/call paths agree at every child. Parent extents still differ from #115.")
    result["bodies_sha256"] = digest(saved)
    return {"bodies.bin": bytes(saved),
            "records.json": (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("objects", type=Path)
    parser.add_argument("--root", type=Path, default=HERE.parents[2])
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, data in run(args.root.resolve(), args.objects.resolve()).items():
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name + " drift")
        print(digest(data), name)
