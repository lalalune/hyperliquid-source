#!/usr/bin/env python3
"""RE-008. Static destinations of the original 258 registered consensus comparisons."""
import argparse
from collections import Counter
from functools import cache
import json
import struct
from verify import HERE, ROOT, SHA, MD, Target, check, sha, compare, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from byte_progress import load_coverage


def imports(target):
    result = {}
    for name in (".rela.dyn", ".rela.plt"):
        s = target.sections[name]
        for va, info, add in struct.iter_unpack("<QQq", target.read(name, s["address"], s["size"])):
            kind = info & 0xffffffff
            if kind not in (6, 7):
                continue
            index = info >> 32
            p = target.sections[".dynsym"]["address"]+index*24
            offset, = struct.unpack("<I", target.read(".dynsym", p, 4))
            strings = target.sections[".dynstr"]
            tail = target.read(".dynstr", strings["address"]+offset, strings["size"]-offset)
            check(0 < tail.find(b"\0") and add == 0, "external symbol")
            result[va] = (kind, index, tail[:tail.index(b"\0")].decode())
    return result


def section(target, addr):
    matches = [s["name"] for s in target.sections.values()
               if s["flags"] & 2 and s["address"] <= addr < s["address"]+s["size"]]
    check(len(matches) == 1, ("unmapped reference", hex(addr)))
    return matches[0]


def describe(target, external, addr):
    sec = section(target, addr)
    entry, slot, rela, symbol, detail = None, "-", "-", "-", "-"
    if sec == ".text":
        entry = addr
        raw = target.body(entry)
    elif sec in (".plt", ".got"):
        if sec == ".plt":
            raw = target.read(sec, addr, 16)
            check(raw[:2] == b"\xff\x25", "PLT indirect jump")
            pointer = addr+6+struct.unpack_from("<i", raw, 2)[0]
            check(section(target, pointer) == ".got.plt", "PLT slot")
        else:
            raw = target.read(sec, addr, 8)
            pointer = addr
        slot = hex(pointer)
        if pointer in target.relative:
            entry = target.relative[pointer]
            rela = "8"
        else:
            kind, index, name = external[pointer]
            check(kind == (7 if sec == ".plt" else 6), "import type")
            rela, symbol = str(kind), f"{index}/{name}"
    else:
        check(sec in (".data.rel.ro", ".rodata"), sec)
        # A 24-byte diagnostic probe. It is not an assumed object extent.
        raw = target.read(sec, addr, 24)
        if addr in target.relative:
            dst = target.relative[addr]
            slot, rela = hex(addr), "8"
            detail = hex(dst)
            _, count, line, column = struct.unpack("<QQII", raw)
            if dst in target.ends:
                entry = dst
            elif section(target, dst) == ".rodata" and 0 < count < 1024 and line and column:
                path = target.read(".rodata", dst, count)
                if path.endswith(b".rs") and all(32 <= b < 127 for b in path):
                    detail += f'/{path.decode()}:{line}:{column}'
    if entry is not None:
        check(entry in target.ends, ("missing FDE", hex(entry)))
        body = target.body(entry)
        return (hex(addr), sec, slot, rela, symbol, hex(entry), len(body), sha(body),
                "-" if sec == ".text" else raw.hex(), detail)
    return (hex(addr), sec, slot, rela, symbol, "-", "-", "-", raw.hex(), detail)


def references(target, registry, selected):
    @cache
    def data(path):
        raw = (ROOT / path).read_bytes()
        check(sha(raw) == registry["evidence_sha256"][path], path)
        return raw

    @cache
    def records(path):
        return json.loads(data(path))

    bodies, operands = [], []
    for r in sorted(selected, key=lambda row: row["start"]):
        start = r["start"]
        end = r["end"]
        code = target.body(start)
        check(r["target"] == "node115" and target.ends[start] == end
              and sha(code) == r["target_body_sha256"], "FDE or target digest")
        s = r["source"]
        source = data(s["path"])
        if s["encoding"] == "hex":
            source = bytes.fromhex(source.decode())
        else:
            check(s["encoding"] == "binary", "encoding")
        source = source[s["offset"]:s["offset"]+len(code)]
        check(sha(source) == s["body_sha256"], "source digest")
        ref = r["relocations"]
        rels = records(ref["path"])
        for key in ref["pointer"]:
            rels = rels[key]
        if isinstance(rels, dict):
            rels = [rels]
        cmp = compare(source, code, rels)
        check(cmp["relocation_qualified"], r["id"])
        ins = list(MD.disasm(code, start))
        check(sum(i.size for i in ins) == len(code), "incomplete function")
        bodies.append((hex(start), hex(end), r["id"], sha(code), sha(source), len(rels),
                       cmp["raw_equal_bytes"], cmp["non_relocation_bytes"]))
        for rel in rels:
            offset, kind = rel["offset"], rel.get("type", rel.get("kind"))
            pc = start+offset
            i, = (i for i in ins if i.address <= pc < i.address+i.size)
            check(rel["addend"] == -4 and pc+4 == i.address+i.size, "operand extent")
            if kind == 4:
                check(i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM
                      and i.imm_size == 4 and i.address+i.imm_offset == pc, "PLT32 field")
                dst = i.operands[0].imm
            else:
                check((kind == 2 and i.mnemonic == "lea") or
                      (kind == 9 and i.mnemonic in ("mov", "call", "jmp")), "RIP instruction")
                check(i.disp_size == 4 and i.address+i.disp_offset == pc and any(
                    o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands), "RIP field")
                dst = i.address+i.size+i.disp
            # Decode the ELF field independently of Capstone. This recovers
            # the observed destination, not an independently linked symbol.
            disp = struct.unpack_from("<i", code, offset)[0]
            check(dst == pc+disp-rel["addend"], "destination disagreement")
            operands.append((hex(start), hex(i.address), offset, kind, rel["addend"], i.mnemonic,
                             bytes(i.bytes).hex(), source[offset:offset+4].hex(), hex(dst)))
    return bodies, operands


def helpers(target, dests, write, selected):
    """Recheck registered complete extents. Freeze the intersection so later work may extend it."""
    pinned = {}
    hashes = {}
    if not write:
        for line in (HERE / "helpers.tsv").read_text().splitlines()[1:]:
            start, _, _, _, key, _, digest, _ = line.split("\t")
            pinned[start] = key
            hashes[start] = digest
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    compared = load_coverage(ROOT, "research/byte-windows.json", components)
    index = {r["start"]: r for r in compared["windows"]+compared.get("extent_mismatches", [])}
    # A later full match replaces the earlier negative in the live registry.
    # Replay the original lengths and hashes from this build's object excerpts.
    if not write:
        saved = json.loads((HERE/"records.json").read_bytes())
        excerpts = bytes.fromhex((HERE/"rebuilt.hex").read_text())
        for old in saved["records"] + list(saved["related"].values()):
            addr = old["start"]
            if old["comparison"] is not None or index[addr]["id"] == pinned[hex(addr)]:
                continue
            active = index[addr]
            check(active["relocation_qualified"] and active["end"] == old["end"]
                  and active["target_body_sha256"] == old["target_body_sha256"], "replacement")
            pos, length = old["source_offset"], old["source_length"]
            digest = sha(excerpts[pos:pos+length])
            check(digest == old["source_body_sha256"] and length != old["end"]-addr, "old extent")
            index[addr] = dict(active, comparison_mode="extent-mismatch",
                               id=f"node115-fp-consensus-signing-{addr:x}",
                               source=dict(body_sha256=digest, length=length))
        # References above already checked these original consensus sections.
        for row in selected:
            addr = row["start"]
            if pinned.get(hex(addr)) == row["id"]:
                active = index[addr]
                check(active["id"] == row["id"] and active["relocation_qualified"],
                      "replacement consensus helper")
                index[addr] = dict(active, source=row["source"])
        # Recheck original object sections when main has since placed the RELAs.
        sources = json.loads((HERE / "helper-sources.json").read_bytes())
        records = {}
        for start, path, encoding, offset, evidence, pointer in sources:
            addr = int(start, 16)
            active = index[addr]
            check(active["id"] == pinned[start] and active["relocation_qualified"],
                  "replacement helper")
            raw = (HERE.parent / path).read_bytes()
            if encoding == "hex":
                raw = bytes.fromhex(raw.decode())
            body = target.body(addr)
            raw = raw[offset:offset+len(body)]
            if evidence not in records:
                records[evidence] = json.loads((HERE.parent / evidence).read_bytes())
            mask = records[evidence]
            for key in pointer:
                mask = mask[key]
            check(sha(raw) == hashes[start] and len(raw) == len(body)
                  and compare(raw, body, mask)["relocation_qualified"], "original helper")
            index[addr] = dict(active, source=dict(body_sha256=sha(raw)))
    rows = []
    for start, n, digest in sorted({d[5:8] for d in dests.values() if d[5] != "-"},
                                   key=lambda item: int(item[0], 16)):
        addr = int(start, 16)
        r = index.get(addr)
        if not write and pinned[start] == "-":
            r = None
        if r is None or r["end"] != addr+n:
            rows.append((start, n, digest, "unmapped", "-", "-", "-", "-"))
            continue
        check(r["target_body_sha256"] == digest and r["target"] == "node115", "helper capture")
        if r.get("comparison_mode") == "extent-mismatch":
            status = "extent-mismatch"
        else:
            check(r["relocation_qualified"], "helper comparison failure")
            status = "dependency" if "dependency" in r else "first-party"
        rows.append((start, n, digest, status, r["id"], r["component"],
                     r["source"]["body_sha256"], r["source"].get("length", n)))
    print("helper intersection", dict(Counter(row[3] for row in rows)))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    target = Target()
    registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    selected = [r for r in registry["windows"] if r["component"] == "consensus"
                and "dependency" not in r and r.get("comparison_mode") != "extent-mismatch"]
    if not args.write:
        pinned = {}
        for line in (HERE / "windows.tsv").read_text().splitlines()[1:]:
            _, _, key, _, digest, *_ = line.split("\t")
            pinned[key] = digest
        original = []
        for active in selected:
            if active["id"] not in pinned:
                continue
            row = active
            while row["source"]["body_sha256"] != pinned[active["id"]]:
                row = row["prior_candidate"]
                for key in ("id", "component", "target", "start", "end", "target_body_sha256"):
                    check(row[key] == active[key], "replacement identity")
            original.append(row)
        selected = original
    check(len(selected) == 258 and sum(r["end"]-r["start"] for r in selected) == 92082, "scope")
    bodies, refs = references(target, registry, selected)
    external = imports(target)
    dests = {p: describe(target, external, p) for p in sorted({int(r[-1], 16) for r in refs})}
    check(len(refs) == 2467, "operand count")
    helper_rows = helpers(target, dests, args.write, selected)
    for file, fields, rows in [
        ("helpers.tsv", "start length target_sha256 comparison id component source_sha256 source_length", helper_rows),
        ("windows.tsv", "start end id target_sha256 source_sha256 operands raw_equal comparable", bodies),
        ("operands.tsv", "start pc offset rela addend op target_instruction source_operand destination", refs),
        ("targets.tsv", "address section slot dynamic_rela dynsym_index/name fde bytes sha256 probe_hex data", dests.values()),
    ]:
        raw = fields.replace(" ", "\t")+"\n"+"".join("\t".join(map(str, row))+"\n" for row in rows)
        if args.write:
            (HERE / file).write_text(raw)
        check((HERE / file).read_bytes() == raw.encode(), file)
        print(file, len(rows), sha(raw.encode()))
    print("node115", SHA)
    print("references", dict(Counter(dests[int(r[-1], 16)][1] for r in refs)))
    print("destinations", dict(Counter(d[1] for d in dests.values())))
    print("distinct FDEs", len({d[5] for d in dests.values()}-{"-"}),
          "external symbols", len({d[4] for d in dests.values()}-{"-"}),
          "Location candidates", sum(".rs:" in d[-1] for d in dests.values()))


if __name__ == "__main__":
    main()
