#!/usr/bin/env python3
"""#3920 static review of the #115 DEX windows and batch-9 edges. Run at repo root."""
import collections
import csv
import fnmatch
import gzip
import hashlib
import json
import mmap
import re
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items")
PREFIX = "RE-007-node115-dex-registry-"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DEX = "dex-registry"
SETTERS = {0x2bf2a60: 0x2beecd0, 0x54cf1b0: 0x54cae80, 0x54cf3c0: 0x54ca6b0}
MAIN = (0x2bac580, 0x44643f0, 0x5479010)
SPOT, PERP = 0x23e6390, 0x38cca40
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, error):
    if not ok:
        raise ValueError(error)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    with open(path, "rb") as f:
        return json.load(f)


def packet(name):
    return read(BASE / (PREFIX + name))


def registry(needed):
    """Read the canonical entries one shard at a time, ignoring the prior candidates."""
    main = read("research/byte-windows.json")
    check(main["targets"]["node115"]["sha256"] == TARGET, "registry target")
    rows = {}
    for shard in [None, *main["shards"]]:
        data = read(shard) if shard else main
        for row in data["windows"]:
            va = row["start"]
            if row["target"] == "node115" and (va in needed or
                    (row["component"] == DEX and not row.get("dependency"))):
                check(va not in rows, f"duplicate {va:#x}")
                rows[va] = row
    return rows


def extent_index(elf):
    # In #115 all .eh_frame CIEs used below have pcrel signed four-byte initial PCs.
    starts = {}
    with open("work/index/node-115-fde.tsv") as f:
        next(f)
        for line in f:
            start, end, size, sect, ptr, cie, *_ = line.split("\t")
            va, stop, at = int(start, 16), int(end, 16), int(ptr, 16)
            # .eh_frame VA = file offset here. Test the CIE pointer, range and PC in the ELF.
            size32, delta, pc, span = struct.unpack_from("<IIiI", elf, at)
            check(0xca6ed8 <= at < 0x1418254 and size32 >= 12 and
                  at + 4 - delta == int(cie, 16) and at + 8 + pc == va and
                  va + span == stop and span == int(size) and sect == ".text", "FDE " + start)
            check(va not in starts, "duplicate FDE")
            starts[va] = stop
    check(len(starts) == 135313, "missing FDE rows")
    return starts


def body(elf, extents, va):
    end = extents[va]
    check(0x1419300 <= va < end <= 0x63f0a00, f".text {va:#x}")
    return elf[va - 0x1000:end - 0x1000]


def instructions(code, va):
    insns = list(md.disasm_lite(code, va))
    check(insns and insns[-1][0] + insns[-1][1] == va + len(code), f"decode {va:#x}")
    return {ip - va: code[ip - va:ip - va + n] for ip, n, _, _ in insns}


def edge(insns, start, site, expected):
    raw = insns[site - start]
    check(len(raw) == 5 and raw[0] == 0xe8, f"not call {site:#x}")
    actual = site + 5 + struct.unpack_from("<i", raw, 1)[0]
    check(actual == expected, f"callee mismatch {site:#x}")
    return [hex(start), hex(site), raw.hex(), hex(actual)]


def source(r):
    src = r["source"]
    length = src.get("length", r["end"] - r["start"])
    at = src["offset"]
    if src["encoding"] == "hex":
        data = bytes.fromhex(Path(src["path"]).read_text())[at:at + length]
    else:
        check(src["encoding"] == "binary", src["path"])
        with open(src["path"], "rb") as f:
            f.seek(at)
            data = f.read(length)
    check(len(data) == length and sha(data) == src["body_sha256"], "source " + r["id"])
    return data


def compare(va, target, probe, fields):
    """Reject fields outside encoded operands, overlapping fields and every unmasked difference."""
    check(len(target) == len(probe) > 0, "unaligned extents")
    masks = set()
    operands = {}
    insns = instructions(target, va)
    offsets = {f["offset"] for f in fields}
    for rel, raw in insns.items():
        # disp32 and rel32 may precede additional immediate bytes.
        if not any(i in offsets for i in range(rel, rel + len(raw) - 3)):
            continue
        op = next(md.disasm(raw, va + rel, 1))
        if op.disp_offset and any(x.type == cs.CS_OP_MEM and x.mem.base == cs.x86.X86_REG_RIP
                                     for x in op.operands):
            # Capstone 5 can report a two-byte disp_size for a 66-prefixed SIMD
            # load. x86-64 [rip+disp32] always uses four bytes. Check those bytes.
            check(struct.unpack_from("<i", raw, op.disp_offset)[0] == op.disp, "disp32")
            operands[rel + op.disp_offset] = (rel, "rip", op.address + op.size + op.disp)
        if op.imm_size == 4:
            branch = op.group(cs.CS_GRP_CALL) or op.group(cs.CS_GRP_JUMP)
            operands[rel + op.imm_offset] = (rel, "branch" if branch else "imm", op.operands[-1].imm)
    facts = []
    for f in fields:
        off, kind = f["offset"], f.get("kind", f.get("type"))
        check(type(off) is int and f.get("width", 4) == 4 and off in operands,
              f"bad field {va:#x}+{off}")
        rel, form, value = operands[off]
        check(form == {2: "rip", 4: "branch", 9: "rip", 22: "imm"}[kind],
              f"operand {va:#x}+{off} kind {kind} form {form}")
        first = off
        if kind == 22:
            first = off - 3
            before = next(md.disasm(probe[first:off + 4], va + first, 1))
            after = next(md.disasm(target[first:off + 4], va + first, 1))
            check(f["relaxation"] == "gottpoff-ie-le" and rel == first and
                  before.mnemonic == after.mnemonic == "mov" and
                  before.operands[0].reg == after.operands[0].reg and
                  before.operands[1].mem.base == cs.x86.X86_REG_RIP and value == -1104,
                  f"TLS {va:#x}+{off}")
        mask = set(range(first, off + 4))
        check(not masks & mask and 0 <= first and off + 4 <= len(target), "overlap")
        masks.update(mask)
        facts.append([off, kind, hex(value)])
    delta = {i for i, (left, right) in enumerate(zip(target, probe)) if left != right}
    check(not delta - masks and len(masks) < len(target), f"unmasked {va:#x}")
    return facts, delta, len(masks)


def raw_runs(diff):
    runs = []
    for i in sorted(diff):
        if not runs or i != runs[-1][-1] + 1:
            runs.append([i, i])
        else:
            runs[-1][-1] = i
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in runs) or "-"


def compare_set(elf, extents, rows, groups):
    files = collections.defaultdict(list)
    for va in groups:
        files[rows[va].get("relocations", {}).get("path")].append(va)
    results, counts, records = {}, collections.defaultdict(collections.Counter), {}
    for path, starts in files.items():
        fields_doc = read(path) if path else None
        for va in starts:
            r = rows[va]
            target = body(elf, extents, va)
            check(extents[va] == r["end"] and sha(target) == r["target_body_sha256"], r["id"])
            probe = source(r)
            fields = []
            if path:
                fields = fields_doc
                for key in r["relocations"]["pointer"]:
                    fields = fields[key]
            facts, delta, masked = compare(va, target, probe, fields)
            group = groups[va]
            counts[group].update(windows=1, size=len(target), raw_bytes=len(target)-len(delta),
                                 raw_equal=int(not delta), masked=masked, fields=len(fields))
            records[va] = [hex(va), group, len(target), len(target)-len(delta), masked,
                           raw_runs(delta), r["id"], sha(target), sha(probe)]
            results[va] = facts
    print("RE-007-i3920-pair23-B-dex", TARGET)
    for group, metrics in sorted(counts.items()):
        print(group, dict(metrics))
    print("DEX field kinds", dict(sorted(collections.Counter(k for va in sorted(results)
          if groups[va] == DEX for _, k, _ in results[va]).items())))
    return results, records


def main():
    with open("artifacts/node/115/hl-node", "rb") as f:
        elf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    check(sha(elf) == TARGET, "wrong node")
    extents = extent_index(elf)
    closure = packet("closure/records.json")
    roots = {int(item["start"], 16): item for key in ("dex_registry_location_fdes", "dex_registry_business_fdes")
             for item in closure[key]}
    visitors = packet("decode9-attribution/attribution.json")["row_visitors"]
    groups = {r[key]: ("visitor" if key == "start" else key) for r in visitors for key in ("start", "element_decoder", "map_builder")}
    check(len(visitors) == 17 and len(groups) == 51, "incomplete row list")
    groups[0x4bf7ee0] = "evm"
    rows = registry(set(roots) | set(groups))
    if "--write" not in sys.argv:
        # Later registrations are outside this snapshot. A withdrawal or a changed
        # source, extent or compared bytes within the snapshot are checked.
        with (HERE / "comparisons.tsv").open() as f:
            pinned = {int(r["start"], 16) for r in csv.DictReader(f, delimiter="\t")}
        with (HERE / "closure.tsv").open() as f:
            pinned |= {int(r["start"], 16) for r in csv.DictReader(f, delimiter="\t")
                       if r["registered_component"] != "-"}
        check(pinned <= rows.keys(), "missing registered window")
        rows = {va: row for va, row in rows.items() if va in pinned}
    groups.update({va: "dex-registry" for va, row in rows.items() if row["component"] == DEX
                   and not row.get("dependency") and not row.get("comparison_mode")})
    check(len(roots) == 393 and len(groups) == 617, "pinned 393 / 565+51+1 scope")
    facts, records = compare_set(elf, extents, rows, groups)
    return elf, extents, rows, roots, visitors, facts, records


HIST = "42a0081a4573d2d320bd493baf903daecf3cabcb"


def history(roots):
    """Streaming extraction for the issue's historical list. Offline replay uses its pinned subset."""
    path = HERE / "historical.txt"
    if "--history" in sys.argv:
        cmd = ["git", "show", HIST + ":research/catalogue/byte-coverage.json"]
        found, carry = set(), b""
        with subprocess.Popen(cmd, stdout=subprocess.PIPE) as proc:
            for block in iter(lambda: proc.stdout.read(1 << 20), b""):
                data = carry + block
                for start, stop in re.findall(rb'"start":\s*([0-9]+),\s*"end":\s*([0-9]+),', data):
                    if int(start) in roots and int(roots[int(start)]["end"], 16) == int(stop):
                        found.add(int(start))
                carry = data[-96:]
            check(proc.wait() == 0, "read historical catalogue")
        publish(path.name, "\n".join(map(hex, sorted(found))) + "\n")
    old = {int(line, 16) for line in path.read_text().splitlines()}
    check(len(old) == 116 and sum(roots[va]["size"] for va in old) == 62162, "historical join")
    return old


def publish(name, text):
    path = HERE / name
    if "--write" in sys.argv:
        path.write_bytes(text.encode())
    else:
        check(path.read_bytes() == text.encode(), f"evidence drift {name}")


def tsv(name, headings, lines):
    publish(name, headings + "\n" + "".join("\t".join(map(str, line)) + "\n" for line in lines))


def relas(elf):
    return {va: value for va, kind, value in struct.iter_unpack("<QQq", elf[0x6be8:0x16a8b0])
            if kind == 8}


def inventory(elf, extents, rows, roots):
    old = history(roots)
    components = read("research/components.json")
    patterns = [(pat, c["id"]) for c in components["components"] for pat in c["patterns"]]
    paths = tuple(c + "/src/" for c in components["known_first_party_crates"])
    locations = {}
    for address, text in relas(elf).items():
        if not (0x63f3c20 <= address < 0x64df248 and 0x430400 <= text < 0xb9ea40):
            continue
        length, line, col = struct.unpack_from("<QII", elf, address - 0x2000 + 8)
        if not (4 <= length <= 256 and 1 <= line <= 50000 and 1 <= col <= 5000):
            continue
        path = elf[text:text+length].decode("ascii", errors="replace")
        if not path.startswith(paths) or not path.endswith(".rs"):
            continue
        owner = next(c for pat, c in patterns if fnmatch.fnmatchcase(path.replace("/src/", "/", 1), pat))
        locations[address] = (owner, f"{path}:{line}:{col}")
    dex = {va for va, (owner, _) in locations.items() if owner == DEX}
    check(len(dex) == 5, "DEX Locations")
    check(sum(r["size"] for r in roots.values()) == 1192033, "closure byte count")
    owners = {}
    with gzip.open(BASE / "RE-001-node115-function-owners/owners.tsv.gz", "rt") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            addr = int(r["start_va"], 16)
            if addr in roots:
                owners[addr] = r
    join, summary = [], collections.defaultdict(collections.Counter)
    for va, item in sorted(roots.items()):
        check(int(item["end"], 16) == extents[va], "closure extent")
        code = body(elf, extents, va)
        others, refs, seen = set(), [], set()
        for off, raw in instructions(code, va).items():
            if len(raw) != 7 or raw[0] not in (0x48, 0x4c) or raw[1] != 0x8d or raw[2] & 0xc7 != 5:
                continue
            addr = va + off + 7 + struct.unpack_from("<i", raw, 3)[0]
            if addr not in locations:
                continue
            owner, text = locations[addr]
            if addr in dex:
                seen.add(addr)
            else:
                others.add(owner)
            refs.append(f"{va + off:#x}>{addr:#x}={text}")
        check(seen == {int(v, 16) for v in item.get("locations", [])}, f"Locations {va:#x}")
        kind = "business" if not seen else ("shared" if others else "dex-only")
        origin = owners[va]
        current = rows[va]["component"] if va in rows else "-"
        if va in rows:
            check(rows[va]["end"] == extents[va] and rows[va]["target_body_sha256"] == sha(code),
                  f"registered extent {va:#x}")
        cohort = "compared" if va in old else "open"
        summary[cohort, kind, current != "-"].update(count=1, size=len(code))
        join.append([hex(va), hex(extents[va]), len(code), kind, cohort, current,
                     origin["class"], origin["owner"], origin["inventories"] or "-",
                     ",".join(sorted(others)) or "-", ";".join(refs) or "-"])
    for key, counts in sorted(summary.items()):
        print("closure", *key[:2], "now-listed" if key[2] else "unlisted", counts["count"], counts["size"])
    tsv("closure.tsv", "start\tend\tbytes\tclass\t42a0081\tregistered_component\tRE001_class\tRE001_owner\tRE001_inventories\tother_Location_components\tLEA_site>Location=path:line:col", join)


def review_edges(elf, extents, rows, visitors, facts):
    edges, table_rows = [], []
    decoded = {}

    def decode(va):
        if va not in decoded:
            decoded[va] = instructions(body(elf, extents, va), va)
        return decoded[va]

    def call(va, site, dest):
        check(dest in extents, f"no FDE at {dest:#x}")
        edges.append(edge(decode(va), va, site, dest))

    def table(va, at, arms):
        raw = decode(va)[at]
        check(raw[:2] == b"\x48\x8d" and raw[2] & 0xc7 == 5, "not table LEA")
        base = va + at + 7 + struct.unpack_from("<i", raw, 3)[0]
        check(0x430400 <= base < 0xb9ea40, "table outside rodata")
        data = elf[base:base + 4 * arms]
        jumps = [base + x - va for x, in struct.iter_unpack("<i", data)]
        check(all(x in decode(va) for x in jumps), f"non-instruction target {va:#x}")
        table_rows.append([hex(va), hex(va+at), raw.hex(), hex(base), data.hex(), ",".join(map(hex, jumps))])
        return tuple(jumps)

    # Re-derive the two direct edges and result tag at each visitor.
    for r in visitors:
        va = r["start"]
        check(extents[va] - va == 490 and rows[va]["component"] == "foundation", "visitor extent")
        check(decode(va)[0xa8] == b"\x3c\x09" and decode(va)[0xb0] == b"\x0f\x10\x44\x24\x28",
              "element success tag or payload")
        check(decode(va)[0x11b] == bytes.fromhex("48b80100000000000080"), "duplicate niche")
        for key, off in [("element_decoder", 159), ("map_builder", 270)]:
            dest = r[key]
            call(va, va + off - 1, dest)
            check([off, 4, hex(dest)] in facts[va] and rows[dest]["component"] == "foundation",
                  "wrong registered row edge")
    check(len({rows[r["start"]]["source"]["body_sha256"] for r in visitors}) == 1, "visitor copies")
    check(len({rows[va]["source"]["body_sha256"] for va in MAIN}) == 1 and
          all(rows[va]["component"] == DEX and extents[va]-va == 969 for va in MAIN), "Main attribution")
    check(len({table(va, 0x11, 11) for va in MAIN}) == 1, "Main jump tables")
    check(rows[0x4bf7ee0]["component"] == "evm", "HyperEvm ownership")
    call(0x4bf7ee0, 0x4bf8141, 0x4aeb2f0)
    call(0x4bf7ee0, 0x4bf8692, 0x4aeb2f0)
    relocations = relas(elf)
    for site, slot, dest in [(0x4bf97bf, 0x64e2988, 0x434b9a0), (0x4bf97cd, 0x64e2990, 0x434b950),
                             (0x4bf9ab8, 0x64e2988, 0x434b9a0), (0x4bf9c45, 0x64e2990, 0x434b950)]:
        raw = decode(0x4bf7ee0)[site - 0x4bf7ee0]
        check(raw[:2] == b"\xff\x15" and site + 6 + struct.unpack_from("<i", raw, 2)[0] == slot
              and relocations[slot] == dest and dest in extents, "HyperEvm context")
        edges.append(["0x4bf7ee0", hex(site), raw.hex(), f"{slot:#x}>{dest:#x}"])
    check(len({table(va, 0x11, 4) for va in SETTERS}) == 1, "setter jump tables")
    for off, count in [(0x34, 4), (0x428, 7)]:
        check(len({table(va, off, count) for va in SETTERS.values()}) == 1, "continuation tables")
    # Each shared caller reaches the same continuation both through the setter
    # and by a group of four explicit selector calls.
    for caller, site, setter, batch in [
            (0x28cd7a0, 0x28cde11, 0x2bf2a60, 0x28d2e05),
            (0x538cd30, 0x538d39d, 0x54cf1b0, 0x539200b),
            (0x5397b50, 0x53981bd, 0x54cf3c0, 0x539ce2b)]:
        continuation = SETTERS[setter]
        check(extents[continuation] - continuation == 1990, "continuation extent")
        call(caller, site, setter)
        call(setter, setter + 0xcf, continuation)
        call(setter, setter + 0x1d7, 0x234d370 if setter == 0x2bf2a60 else 0x5b97860)
        for i in range(4):
            pc = batch + i * 13
            arg = b"\xbe" + struct.pack("<I", i) if i else b"\x31\xf6"
            check(decode(caller)[pc-caller-len(arg)] == arg, f"selector {i}")
            call(caller, pc, continuation)
    # The largest three shared functions each reach one of the exchange retain/reset copies.
    call(0x54a9c70, 0x54acb43, 0x4de2e00)
    call(0x54b66b0, 0x54b92b7, 0x4de0910)
    call(0x2bdf8f0, 0x2be24ae, 0x2dceaf0)

    # The central SpotDeploy route and the registration route have distinct cleanup.
    call(0x2948700, 0x29489ef, 0x2c56940)
    call(0x2c56940, 0x2c56a27, 0x2c53850)
    call(0x2c53850, 0x2c53c01, SPOT)
    call(0x38b3f90, 0x38b4206, 0x446bf60)
    call(0x38b3f90, 0x38b4230, 0x3f10940)
    call(0x3f10940, 0x3f10952, PERP)
    site = 0x2c46dc7
    raw = decode(0x2c46270)[site - 0x2c46270]
    slot = site + 6 + struct.unpack_from("<i", raw, 2)[0]
    check(raw[:2] == b"\xff\x15" and slot == 0x64e7c38 and relas(elf)[slot] == 0x38b3f90,
          "registration route GOT")
    edges.append(["0x2c46270", hex(site), raw.hex(), "0x64e7c38>0x38b3f90"])
    for va, tls, index, sides, length in [(SPOT, 0x26a0430, 0x242cc40, 0x242d670, 428),
                                          (PERP, 0x3f11000, 0x38eea60, 0x38ed080, 78)]:
        check(extents[va] - va == 477 and extents[sides] - sides == length, "cleanup or ctor size")
        for off, dest in [(0x1b0, tls), (0x1c2, index), (0x1ca, sides)]:
            call(va, va + off, dest)
    for va, site, encoded in [
            (0x2c53850, 0x2c53c06, "4d8ba6e83a0000"), (0x2c53850, 0x2c53c0d, "4d3ba6d83a0000"),
            (0x2c53850, 0x2c53c2b, "4903bee03a0000"), (0x2c53850, 0x2c53c3a, "ba20010000"),
            (0x2c53850, 0x2c53c48, "4d89a6e83a0000"), (0x3f10940, 0x3f1097a, "ba20010000")]:
        check(decode(va)[site-va].hex() == encoded, "book insertion")
    old = read(BASE / "RE-007-node115-m-dex-registry-a/candidate.json")["windows"][0]
    check(old["start"] == PERP and old["end"] == extents[PERP] and len(source(old)) == 476 and
          old["target_body_sha256"] == sha(body(elf, extents, PERP)), "prior mismatch")
    tsv("edges.tsv", "caller\tsite\tencoding\tcallee", edges)
    tsv("tables.tsv", "function\tLEA_site\tencoding\ttable_base\tbytes\tarm_offsets", table_rows)
    print("checked calls", len(edges), "checked switch tables", len(table_rows))
    print("historical constructor source 476 vs 477, no aligned comparison")
    print("constructor side cleanup extents", 428, 78)


def controls(elf, extents, rows, visitors):
    rejected = collections.Counter()

    def reject(label, operation, *args):
        try:
            operation(*args)
        except ValueError:
            rejected[label] += 1
        else:
            raise ValueError("accepted " + label)

    for r in visitors:
        va = r["start"]
        code = body(elf, extents, va)
        src = source(rows[va])
        spec = rows[va]["relocations"]
        fields = read(spec["path"])
        for key in spec["pointer"]:
            fields = fields[key]
        reject("unmasked-tag", compare, va, code, src[:169] + b"\x08" + src[170:], fields)
        shifted = [dict(f, offset=160) if f["offset"] == 159 else f for f in fields]
        reject("shifted-mask", compare, va, code, src, shifted)
        for field, key in [(159, "element_decoder"), (270, "map_builder")]:
            mutant = bytearray(code)
            mutant[field] ^= 1
            # Masked equality alone accepts a wrong callee. The independent edge must reject it.
            compare(va, bytes(mutant), src, fields)
            reject("retarget-" + key, edge, instructions(bytes(mutant), va), va, va + field - 1, r[key])
    reject("extent", compare, PERP, body(elf, extents, PERP), bytes(476), [])
    reject("cleanup-swap", edge, instructions(body(elf, extents, SPOT), SPOT),
           SPOT, SPOT + 0x1ca, 0x38ed080)
    print("rejected in-memory controls", sum(rejected.values()), dict(rejected))


def evidence(elf, extents, rows, roots, visitors, facts, records):
    review_edges(elf, extents, rows, visitors, facts)
    controls(elf, extents, rows, visitors)
    inventory(elf, extents, rows, roots)
    tsv("comparisons.tsv", "start\tgroup\tbytes\traw_equal_bytes\tmasked_bytes\traw_difference_offsets_inclusive\twindow_id\ttarget_sha256\tsource_sha256",
        [records[k] for k in sorted(records)])
    print("PASS, no captured code executed")


def constructors(path):
    """Independent comparison of the paired candidate without adding registry rows."""
    with open("artifacts/node/115/hl-node", "rb") as f:
        elf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    check(sha(elf) == TARGET, "target")
    extents = extent_index(elf)
    probe = (path / "book.bin").read_bytes()
    check(sha(probe) == "fd24981a8cb482901f72f1352b33c77852ba3bf1215a1c18c744d657221f8306", "paired source")
    print("RE-007-i3920-pair23-B-dex", TARGET)
    print("probe", sha(probe), "bytes", len(probe))
    for name, va, component in [("candidate.json", PERP, DEX), ("spot-candidate.json", SPOT, "orderbook")]:
        r = read(path / name)["windows"][0]
        code = body(elf, extents, va)
        check((r["start"], r["end"], r["component"]) == (va, extents[va], component)
              and r["source"]["length"] == len(probe) and r["source"]["body_sha256"] == sha(probe)
              and r["target_body_sha256"] == sha(code), "constructor identity")
        fields = read(path / "comparison.json")
        for key in r["relocations"]["pointer"]:
            fields = fields[key]
        facts, delta, masked = compare(va, code, probe, fields)
        print(hex(va), "raw", len(code)-len(delta), "outside masks", len(code)-masked,
              "raw difference offsets inclusive", raw_runs(delta))
        for field, (offset, kind, actual) in zip(fields, facts):
            address = int(actual, 16)
            check(address == field.get("destination", field.get("tls_offset")), "wrong target")
            sizes = ""
            if "linked_size" in field:
                check(extents[address] - address == field["linked_size"], "callee extent")
                sizes = f"probe/target helper sizes {field['local_size']}/{field['linked_size']}"
            print(offset, kind, actual, sizes or "-")
    print("PASS, helper identity open")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--constructor":
        constructors(Path(sys.argv[2]))
    else:
        check(set(sys.argv[1:]) <= {"--history", "--write"}, "unknown options")
        evidence(*main())
