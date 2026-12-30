"""Reconcile the 27 historical discrepancies with a separate fully linked Rust probe.

Run at repository root. --built points at an isolated x86_64-unknown-linux-gnu/release.
This reads the original reference checker without writing in its packet or registry.
"""
import argparse
import collections
import copy
import csv
import hashlib
import io
import importlib.util
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
WI = Path("research/work-items")
RC = WI / "RE-009-i3910-storage-reference-check"
PREV = WI / "RE-009-i3910-archive-decoders"
sys.path.insert(0, str(RC))
import refs  # noqa: E402
spec = importlib.util.spec_from_file_location("reference_verify", RC / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)

A, N = 0x1968f20, 12255
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require, SAME = refs.require, refs.SAME


def digest(data):
    return hashlib.sha256(data).hexdigest()


def root(rows):
    item, = (r for r in rows if r["start"] == hex(A))
    return item


def masks(fields):
    return [(f["offset"], 4) for f in fields]


def masked_hash(data, fields):
    return digest(refs.raw_equal.closure.masked(data, masks(fields)))


def score(row):
    return sum(f["class"] in SAME for f in row["fields"])


def build_rows(release, target, old):
    """Run the original comparator on post-ThinLTO objects. Discard its placed bytes."""
    folder = release / "deps"
    bad = {int(f["to"], 16) for f in old["fields"] if f["class"] not in SAME}
    rows = refs.windows(folder, target, sorted({A, *bad}), refs.placer.library())
    for r in rows:
        r.pop("body")
        r["harness"] = HERE.name
    main = root(rows)
    # A matching sibling elsewhere in the graph is not a hit on this specific call.
    needed = {(f["to"], f["compiled"].get("function"))
              for f in main["fields"] if f["class"] in ("code", "callees") and int(f["to"], 16) in bad}
    children = [r for r in rows if (r["start"], r["symbol"]) in needed]
    children = list({json.dumps(r, sort_keys=True): r for r in children}.values())
    require(len(children) == len(needed), "missing or ambiguous child")
    return [main] + sorted(children, key=lambda r: int(r["start"], 16))


def post_lto(release, main):
    hits = []
    for path in sorted((release / "deps").glob("decode_reference-*.o")):
        data = path.read_bytes()
        if "no-opt" in path.name or data[:4] != b"\x7fELF" or struct.unpack_from("<HH", data, 16) != (1, 62):
            continue
        obj = refs.uc.Object(data)
        for names, sec, offset, size in obj.functions():
            if size != N or main["symbol"] not in [refs.plain(n) for n in names]:
                continue
            body, fields = obj.body(sec, offset, size)
            require(fields == tuple(masks(main["fields"])), "object fields")
            rels = {p-offset: [kind, add] for p, (kind, _, add) in obj.relocations(sec).items()
                    if offset <= p < offset+size}
            hits.append((body, rels, {"file": path.name, "object_sha256": digest(data),
                                      "function_sha256": digest(body)}))
    selected, = hits
    return selected


def linked(release, main):
    """Read genuine --emit-relocs output, all 172 operands and all actual GOT/PLT resolutions."""
    from elftools.elf.elffile import ELFFile

    body, rels, obj = post_lto(release, main)
    elf_data = (release / "decode-reference").read_bytes()
    elf = ELFFile(io.BytesIO(elf_data))
    text = elf.get_section_by_name(".text")
    symtab = elf.get_section_by_name(".symtab")
    syms = [s for s in symtab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    primary, = (s for s in syms if refs.plain(s.name) == main["symbol"] and s["st_size"] == N)
    start = primary["st_value"]
    raw = text.data()[start-text["sh_addr"]:][:N]
    require(masked_hash(raw, main["fields"]) == digest(body) == main["sha256"], "text changed in link")
    reloc = elf.get_section_by_name(".rela.text")
    names = elf.get_section(reloc["sh_link"])
    dynamic = elf.get_section_by_name(".rela.dyn")
    imports = elf.get_section(dynamic["sh_link"])
    got = {r["r_offset"]: (r["r_info_type"], r["r_addend"], imports.get_symbol(r["r_info_sym"]).name)
           for r in dynamic.iter_relocations()}
    plt = elf.get_section_by_name(".rela.plt")
    plt_slots = {r["r_offset"]: imports.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()}
    txt = text.data()
    locs = collections.defaultdict(list)
    for s in syms:
        locs[s["st_value"]].append(s)
    fields = {f["offset"]: f for f in main["fields"]}
    results = []
    for r in reloc.iter_relocations():
        p = r["r_offset"]
        if not start <= p < start+N:
            continue
        off, k, sym, add = p-start, r["r_info_type"], names.get_symbol(r["r_info_sym"]), r["r_addend"]
        f = fields[off]
        require(k == f["kind"] == rels[off][0], "relocation kind")
        slot = p+4+struct.unpack_from("<i", raw, off)[0]
        want = sym["st_value"]+add+4
        row = {"offset": off, "kind": k, "name": sym.name, "value": sym["st_value"],
               "addend": add, "object_addend": rels[off][1]}
        if k == 9:
            kind, addr, imported = got[slot]
            require((kind == 8 and addr == want) or (kind == 6 and imported == sym.name), "GOT resolution")
            row["got"] = [slot, kind, addr, imported]
            resolved = addr
        elif k == 4 and not sym["st_value"]:
            entry = elf.get_section_by_name(".plt")
            index = slot-entry["sh_addr"]
            cell = entry.data()[index:][:6]
            require(cell[:2] == b"\xff\x25", "PLT jump")
            loc = slot+6+struct.unpack_from("<i", cell, 2)[0]
            require(plt_slots[loc] == sym.name, "PLT import")
            row["plt"] = [slot, loc, sym.name]
            resolved = 0
        else:
            require(k in (2, 4) and slot == want, "direct operand")
            resolved = slot
        ref = f["compiled"]
        if "function" in ref:
            at = resolved-f["delta"]
            require(any(s["st_size"] == ref["size"] for s in locs[at]), "linked function size")
            code = txt[at-text["sh_addr"]:][:ref["size"]]
            require(digest(refs.raw_equal.closure.masked(code, [(o, 4) for o in ref["fields"]]))
                    == ref["sha256"], "different linked function")
            row["linked_function_sha256"] = digest(code)
        if "undefined" in ref:
            require(ref["undefined"] == sym.name, "external name")
        results.append(row)
    results.sort(key=lambda x: x["offset"])
    return {"object": obj, "elf_sha256": digest(elf_data), "start": hex(start),
            "function_sha256": digest(raw), "relocations": results}, body, raw


def check_link(meta, body, raw, main):
    require(len(raw) == len(body) == N and digest(raw) == meta["function_sha256"], "linked size or digest")
    require(digest(body) == main["sha256"] == meta["object"]["function_sha256"], "object digest")
    start = int(meta["start"], 16)
    result = bytearray(body)
    kinds = collections.Counter()
    for rel, f in zip(meta["relocations"], main["fields"], strict=True):
        off, kind = rel["offset"], rel["kind"]
        require((off, kind) == (f["offset"], f["kind"]), "linked relocation order")
        require(body[off:off+4] == bytes(4), "object relocation bytes")
        symbol = rel["value"]+rel["addend"]+4
        kinds[kind] += 1
        if kind == 9:
            operand, typ, addr, imported = rel["got"]
            require((typ == 8 and addr == symbol) or (typ == 6 and imported == rel["name"]), "linked GOT")
        elif "plt" in rel:
            operand, _, name = rel["plt"]
            require(kind == 4 and name == rel["name"] and symbol == 0, "linked PLT")
        else:
            operand = symbol
        struct.pack_into("<i", result, off, operand-(start+off+4))
    require(kinds == {2: 54, 4: 69, 9: 49} and bytes(result) == raw, "linked operand replay")


def discrepancies(target, old, rows):
    main = root(rows)
    before = {r["field"]: r for r in csv.DictReader((RC.parent / 'RE-009-i3910-storage-integration/baseline' / "differences.tsv").read_text(encoding="utf-8").splitlines(), delimiter="\t")
              if r["window"] == hex(A)}
    prior = json.loads((PREV / "comparison.json").read_text(encoding="utf-8"))["windows"]["evm"]
    obj = json.loads((PREV / "objects.json").read_text(encoding="utf-8"))["evm"]
    rels = obj["sections"][obj["symbol"]]["refs"]
    by_use = {int(b["field"], 16): b for b in prior["bindings"]}
    first = {}
    child = {(r["start"], r["symbol"]): r for r in rows[1:]}
    require(len(before) == 27 and len(rels) == 172 and len(by_use) == 61, "historical inventory")
    out = ["field\tfirst_use\tnode_address\tprior_destination\tprior_basis\told_class\told_bytes\tlinked_class"
           "\tlinked_bytes\tnode_bytes\tchild_fields"]
    for rel, a, b in zip(rels, old["fields"], main["fields"], strict=True):
        off, kind, _, name = rel
        key = hex(off)
        require((off, kind, a["to"], a["delta"]) == (a["offset"], a["kind"], b["to"], b["delta"]) and
                (off, kind) == (b["offset"], b["kind"]), f"{key} field identity")
        use = first.setdefault(name, off)
        proof = by_use[use]
        if a["class"] in SAME:
            require(key not in before and b["class"] == a["class"], f"{key} regression")
            continue
        require((before[key]["class"], before[key]["node_address"]) == (a["class"], a["to"]), "old field")
        require(proof.get("callee", proof["destination"]) == a["to"], "prior destination")
        require(a["compiled"]["size"] == proof["compiler_bytes"], "prior reference size")
        dst = int(a["to"], 16)
        size = target.elf.fdes[dst]["end"] - dst
        c = child.get((b["to"], b["compiled"]["function"]))
        if b["class"] == "code":
            require(c is not None and c["sha256"] == b["compiled"]["sha256"], "wrong or missing child")
        count = f'{score(c)}/{len(c["fields"])}' if c else "-"
        out.append("\t".join(map(str, [key, hex(use), a["to"], proof["destination"], proof["basis"], a["class"],
                                        a["compiled"]["size"], b["class"], b["compiled"]["size"], size, count])))
    require(len(out) == 28 and len(first) == 61, "incomplete reconciliation")
    return "\n".join(out)+"\n"


def controls(target, main, meta, body, raw):
    def fail(fn, *args):
        try:
            fn(*args)
        except ValueError:
            return
        raise ValueError("corruption accepted")

    for off, key, bad in [(0x4d0, "to", "0x41d5d91"), (0x670, "class", "code")]:
        trial = copy.deepcopy(main)
        next(f for f in trial["fields"] if f["offset"] == off)[key] = bad
        fail(verify.check, target, trial)
    trial = copy.deepcopy(main)
    next(f for f in trial["fields"] if f["offset"] == 0x1d5)["compiled"]["sha256"] = "0"*64
    fail(verify.check, target, trial)
    for key in [0x4d0, 0x670]:
        trial = copy.deepcopy(meta)
        rel = next(r for r in trial["relocations"] if r["offset"] == key)
        if "got" in rel:
            rel["got"][2] += 1
        else:
            rel["value"] += 1
        fail(check_link, trial, body, raw, main)
    changed = bytearray(raw)
    changed[0x9b0] ^= 1
    fail(check_link, dict(meta, function_sha256=digest(changed)), body, changed, main)
    print("PASS six corruptions rejected (destination, class, callee, GOT, direct, instruction)")
    prior = (HERE / "old-reader.bin").read_bytes()
    changed = [i for i, (x, y) in enumerate(zip(prior, body, strict=True)) if x != y]
    require(changed == list(range(0x9b0, 0x9b8))+list(range(0x16c8, 0x16d8)), "unexpected old reader delta")
    for pc, call in [(0x9b0, 0x9b8), (0x16c8, 0x16d8)]:
        require(prior[call-5:call] == bytes.fromhex("ba01000000") and body[pc:pc+5] == bytes.fromhex("410fb65624"),
                "map mode selector")
    print("PASS old reader differs in exactly 24 instruction bytes at the two mode selectors")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--built", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.built is not None, "need fresh compiler output")
    target = refs.Target()
    require(digest(target.elf.data) == SHA, "node #115 digest")
    old = root(json.loads((RC.parent / 'RE-009-i3910-storage-integration/baseline' / "records.json").read_text(encoding="utf-8")))
    verify.check(target, old)
    require(old["bytes"] == N and score(old) == 145, "history drift")
    if args.built:
        rows = build_rows(args.built, target, old)
        meta, body, raw = linked(args.built, root(rows))
        if args.write:
            (HERE / "records.json").write_text(json.dumps(rows, indent=2)+"\n", encoding="utf-8")
            (HERE / "link.json").write_text(json.dumps(meta, indent=2)+"\n", encoding="utf-8")
            (HERE / "object.bin").write_bytes(body)
            (HERE / "linked.bin").write_bytes(raw)
    else:
        rows = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        meta = json.loads((HERE / "link.json").read_text(encoding="utf-8"))
        body = (HERE / "object.bin").read_bytes()
        raw = (HERE / "linked.bin").read_bytes()
    for row in rows:
        verify.check(target, row)
    primary = root(rows)
    require(score(primary) == 163 and len(primary["fields"]) == 172, "expected immediate reference score")
    check_link(meta, body, raw, primary)
    table = discrepancies(target, old, rows)
    if args.write:
        (HERE / "comparison.tsv").write_text(table, encoding="utf-8")
    require((HERE / "comparison.tsv").read_text(encoding="utf-8") == table, "comparison mismatch")
    print("PASS #115 0x1968f20 12255 B, 11567 nonfield bytes, 172 linked relocations (54 PC32, 69 PLT32, 49 GOT)")
    print(f'Rust ELF {meta["elf_sha256"]}  function {meta["function_sha256"]}')
    print("PASS 145/172 historical, 163/172 linked, 18 improved, 0 regressions, 9 unresolved")
    for r in rows[1:]:
        print(f'{r["start"]} {r["bytes"]} B child {score(r)}/{len(r["fields"])}')
    controls(target, primary, meta, body, raw)


if __name__ == "__main__":
    main()
