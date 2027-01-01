#!/usr/bin/env python3
"""RE-007 #3920. Rebuild reserve-weight unwind data at observed #115 placements. MIT."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc
from unwind_compare_115 import require

PROBE = HERE.parent / "RE-007-i3920-dex-registry-reserve-weight"
WORK = ROOT / "work/i3920-pair-b"
MANIFEST = "1115998c1e75a8e9ea1360155d89f7b0e2943773841d73cac97d0e2c26df9c8f"
# State prefix -> text, caller, header index, FDE and LSDA. Placement inputs only.
PLAN = {0x1330: (0x55f5af0, 0x58c23a0, 107342, 0x135ec00, 0x3b629c),
        0x07c0: (0x55f5cc0, 0x58c2300, 107343, 0x135ec54, 0x3b62c0)}
CIE, SLOT, PERSONALITY = 0x103d604, 0x64efa28, 0x5cad7b0
CMD = "cargo +1.95.0 rustc --release --offline --locked -j1 -q -- -Csave-temps"
sha = lambda b: hashlib.sha256(b).hexdigest()
u32 = lambda b, n: struct.unpack_from("<I", b, n)[0]
i32 = lambda b, n: struct.unpack_from("<i", b, n)[0]


def build():
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        base = Path(tmp)
        probe = base / "probe"
        manifest = (PROBE / "MANIFEST.sha256").read_bytes()
        require(sha(manifest) == MANIFEST, "probe manifest")
        for line in manifest.decode().splitlines():
            digest, path = line.split()
            require(sha((PROBE / path).read_bytes()) == digest, path)
            if path.endswith((".rs", ".toml", ".lock")):
                (probe / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(PROBE / path, probe / path)
        env = dict(os.environ, CARGO_HOME=str(base / "home"), TMPDIR=tmp, CARGO_INCREMENTAL="0",
                   CARGO_TARGET_DIR=str(base / "out"), CARGO_NET_OFFLINE="true", RUSTFLAGS="")
        subprocess.run(CMD.split(), cwd=probe, env=env, check=True)
        objects = (p.read_bytes() for p in (base / "out/release/deps").glob("dex_reserve-*.rcgu.o"))
        matches = [data for data in objects if b"_ZN11dex_reserve7reserve17h" in data]
        obj, = matches
        return obj


def window(shard, pc, body):
    path = ROOT / f"research/byte-windows/{shard}.json"
    row, = [r for r in json.loads(path.read_bytes())["windows"]
            if r["start"] < pc + len(body) and r["end"] > pc]
    require((row["target"], row["start"], row["end"], row["target_body_sha256"]) ==
            ("node115", pc, pc + len(body), sha(body)), "registered extent/hash")
    src = row["source"]
    start = src["offset"]
    excerpt = (ROOT / src["path"]).read_bytes()[start:start + len(body)]
    require(len(excerpt) == src["length"] and sha(excerpt) == src["body_sha256"], "registered source")
    return row, excerpt


def object_rows(obj):
    rows = {}
    for names, idx, off, size in obj.functions():
        if not names[0].startswith("_ZN11dex_reserve7reserve17h"):
            continue
        body = obj.section(idx)
        require(off == 0 and size == len(body) == 453, "STT_FUNC")
        prefix = u32(body, 0x19) - 16
        require(prefix in PLAN and prefix not in rows, "state length load")
        frame = obj.frame(idx, 0)
        eh, pos, end, (cie, desc), cp = obj._sites[idx, 0]
        fde = obj.section(eh)[pos:end]
        require(desc["augmentation"] == "zPLR" and len(cie) == 32 and len(fde) == 84
                and frame["range"] == size and frame["personality"] == "rust_eh_personality", "frame")
        rel = obj.relocations(eh)
        fields = [k for k in sorted(rel) if cp <= k < cp + len(cie) or pos <= k < end]
        require(fields == [cp+19, pos+8, pos+17] and all(rel[k][2] == 0 for k in fields), "EH RELAs")
        (slot, a), text, (table, b) = [obj.place(rel[k]) for k in fields]
        require(text == (idx, 0) and a == b == 0 and obj.section_name(table) ==
                ".gcc_except_table." + names[0] and not obj.relocations(table), "LSDA binding")
        at, = obj.relocations(slot)
        kind, sym, add = obj.relocations(slot)[at]
        require((at, kind, add, obj.symbol(sym)) == (0, 1, 0, "rust_eh_personality")
                and obj.section(slot) == bytes(8), "DW.ref relocation")
        table_bytes = obj.section(table)
        require(len(frame["lsda"]) == 33 and table_bytes == frame["lsda"] + bytes(3)
                and obj.sh[table][8] == 4, "exception section")
        rows[prefix] = (names[0], idx, body, frame, cie, fde, table_bytes, fields)
    require(rows.keys() == PLAN.keys(), "two layouts")
    return rows


def wrong_lsda_symbol(data, rows):
    # Exchange one actual ELF64 r_info with its sibling while preserving addend, type
    # and table contents. A content-only comparison would miss this association.
    obj = uc.Object(data)
    eh, = [i for i in obj.rela if obj.section_name(i) == ".eh_frame"]
    base, size = obj.rela[eh][4:6]
    info = {struct.unpack_from("<Q", data, at)[0]: at+8 for at in range(base, base+size, 24)}
    a, b = [info[rows[k][-1][-1]] for k in PLAN]
    bad = bytearray(data)
    bad[a:a+8] = data[b:b+8]
    try:
        object_rows(uc.Object(bytes(bad)))
    except ValueError as exc:
        require(str(exc) == "LSDA binding", "unexpected control failure")
        return dict(r_info_offset=hex(a), original=data[a:a+8].hex(),
                    replacement=data[b:b+8].hex(), rejected_by=str(exc))
    raise ValueError("redirected exception table accepted")


class Node:
    def __init__(self):
        self.data = (ROOT / uc.TARGET).read_bytes()
        require(sha(self.data) == uc.SHA256 and struct.unpack_from("<H", self.data, 18)[0] == 62, "#115")
        self.secs = {s["name"]: s for s in uc.sections(self.data)}
        self.h = self.secs[".eh_frame_hdr"]["address"]
        h = self.read(".eh_frame_hdr", self.h, 12)
        self.count = u32(h, 8)
        require(h[:4] == bytes.fromhex("011b033b") and self.h + 4 + i32(h, 4) ==
                self.secs[".eh_frame"]["address"] and 12 + 8*self.count ==
                self.secs[".eh_frame_hdr"]["size"], "header")

    def read(self, section, va, size):
        s = self.secs[section]
        pos = va - s["address"]
        require(0 <= pos <= s["size"] - size and s["type"] != 8, section)
        start = s["offset"] + pos
        return self.data[start:start+size]

    def lookup(self, pc, size):
        lo, hi = 0, self.count
        while lo < hi:
            mid = (lo + hi) // 2
            row = self.read(".eh_frame_hdr", self.h + 12 + 8*mid, 8)
            start = self.h + i32(row, 0)
            if start == pc:
                va = self.h + i32(row, 4)
                fde = self.read(".eh_frame", va, 16)
                require(va + 8 + i32(fde, 8) == pc and u32(fde, 12) == size and u32(fde, 4) > 0,
                        "FDE extent")
                return mid, va, row
            if start < pc:
                lo = mid + 1
            else:
                hi = mid
        raise ValueError(f"missing FDE for {pc:#x}")


def bind_code(node, obj, idx, pc, caller, body, sites):
    target = node.read(".text", pc, len(body))
    row, saved = window("fp-dex-registry", pc, target)
    require(row["component"] == "dex-registry" and row["evidence"] ==
            str((PROBE / "records.json").relative_to(ROOT)) and saved == body, "registry binding")
    ref = row["relocations"]
    key, n, field = ref["pointer"]
    record = json.loads((ROOT / ref["path"]).read_bytes())[key][n]
    relas = record[field]
    require(record["start"] == pc and len(relas) == len(obj.relocations(idx)) == 15, "text RELAs")
    fixed = bytearray(body)
    for r in relas:
        at = r["offset"]
        kind, sym, add = obj.relocations(idx)[at]
        name, _, sec, _, _ = obj.syms[sym]
        require((kind, obj.text(name) or obj.section_name(sec), add, r["width"]) ==
                (r["type"], r["symbol"], -4, 4) and u32(body, at) == 0, "RELA mismatch")
        struct.pack_into("<i", fixed, at, int(r["destination"], 16) + add - pc - at)
    require(fixed == target, "pinned operand or code mismatch")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    node.lookup(caller, 153)
    parent = node.read(".text", caller, 153)
    call, = [va for va, size, op, _ in md.disasm_lite(parent, caller)
             if op == "call" and size == 5 and parent[va-caller] == 0xe8
             and va + 5 + i32(parent, va-caller+1) == pc]
    require(call == caller + 0x2a, "arm 66 xref")
    ins = list(md.disasm_lite(target, pc))
    boundaries = {va-pc for va, *_ in ins} | {len(target)}
    require(sum(i[1] for i in ins) == len(target), "partial decode")
    calls = []
    for start, size, pad, action in sites:
        end = start + size
        require({start, end, pad} <= boundaries, "non-instruction LSDA edge")
        offsets = [va-pc for va, n, op, _ in ins if op == "call" and start <= va-pc+n-1 < end]
        calls.append(offsets)
    require(calls[1:] == [[0x1a2], [0x1b2], [0x1ba, 0x1bf]] and
            sum(map(len, calls)) == sum(op == "call" for _, _, op, _ in ins) == 12, "call-site coverage")
    return dict(id=row["id"], caller=hex(caller), call=hex(call), xref=parent[42:47].hex(),
                object_sha256=sha(body), target_sha256=sha(target), raw_differences=diff(body, target),
                rela_count=len(relas), calls_by_site=calls, error_tail=target[0x17c:].hex())


def diff(before, after):
    return [i for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b]


def placed(raw, values):
    result = bytearray(raw)
    for offset, delta in values.items():
        struct.pack_into("<i", result, offset, delta)
    return bytes(result)


def compare(expected, observed):
    require(expected == observed, "placed bytes differ")


def reject(expected, alternate):
    try:
        compare(expected, alternate)
    except ValueError:
        return
    raise ValueError("control accepted")


def check_block(node, section, va, raw, linked):
    actual = node.read(section, va, len(linked))
    compare(linked, actual)
    for i in range(len(actual)):
        bad = bytearray(actual)
        bad[i] ^= 1
        reject(linked, bad)
    return dict(section=section, va=hex(va), object_hex=raw.hex() if raw else None,
                placed_hex=linked.hex(), target_hex=actual.hex(),
                raw_differences=diff(raw, actual) if raw else None, byte_controls=len(actual))


def run():
    WORK.mkdir(parents=True, exist_ok=True)
    node = Node()
    data = build()
    require(data == build(), "clean objects differ")
    obj = uc.Object(data)
    rows = object_rows(obj)
    blocks, results = {}, []
    wrong_symbol = wrong_lsda_symbol(data, rows)
    # The shared CIE uses a DW.ref pointer to a relocated personality slot.
    cie = rows[0x1330][4]
    require(cie == rows[0x7c0][4] and u32(cie, 19) == 0, "shared CIE")
    blocks["cie"] = check_block(node, ".eh_frame", CIE, cie, placed(cie, {19: SLOT-CIE-19}))
    blocks["slot"] = check_block(node, ".data", SLOT, bytes(8), bytes(8))
    dyn = node.secs[".rela.dyn"]
    rels = struct.iter_unpack("<QQq", node.read(".rela.dyn", dyn["address"], dyn["size"]))
    reloc, = [dyn["address"] + j*24 for j, (addr, _, _) in enumerate(rels) if addr == SLOT]
    blocks["relative"] = check_block(node, ".rela.dyn", reloc, None, struct.pack("<QQq", SLOT, 8, PERSONALITY))
    node.lookup(PERSONALITY, 1439)
    runtime = node.read(".text", PERSONALITY, 1439)
    std, linked = window("dep-rust-std", PERSONALITY, runtime)
    require(linked == runtime and std["label"].endswith(" rust_eh_personality"), "personality identity")
    for prefix, (pc, caller, index, va, table) in PLAN.items():
        name, idx, body, frame, _, fde, lsda, fields = rows[prefix]
        mid, found, _ = node.lookup(pc, len(body))
        require((mid, found) == (index, va) and u32(fde, 8) == u32(fde, 17) == 0, "placement")
        header = struct.pack("<ii", pc-node.h, va-node.h)
        blocks[f"header_{pc:x}"] = check_block(node, ".eh_frame_hdr", node.h+12+8*index, None, header)
        predicted = placed(fde, {4: va+4-CIE, 8: pc-va-8, 17: table-va-17})
        blocks[f"fde_{pc:x}"] = check_block(node, ".eh_frame", va, fde, predicted)
        blocks[f"lsda_{pc:x}"] = check_block(node, ".gcc_except_table", table, lsda, lsda)
        actual = node.read(".gcc_except_table", table, 36)
        parsed = uc.parse_lsda(actual, 0, len(actual), None)
        require(parsed["sites"] == frame["sites"] == [(0,387,0,0), (387,37,426,0),
                (429,10,447,1), (439,14,0,0)] and parsed["filters"] == {1: (-1,)}
                and parsed["raw"] == frame["lsda"], "LSDA sites, actions and logical extent")
        code = bind_code(node, obj, idx, pc, caller, body, parsed["sites"])
        # Same contents, different addresses. A decoded-table comparison alone accepts the swap.
        other_pc, _, _, other_va, other_table = next(v for v in PLAN.values() if v[0] != pc)
        require(node.read(".gcc_except_table", other_table, 36) == actual, "twin LSDA precondition")
        reject(predicted, placed(predicted, {17: other_table-va-17}))
        reject(predicted, placed(predicted, {8: other_pc-va-8}))
        reject(header, placed(header, {4: other_va-node.h}))
        results.append(dict(start=hex(pc), prefix=hex(prefix), symbol=name, header_index=index,
                            object_eh_pc32_offsets=fields, code=code, sites=parsed["sites"],
                            result="equal", fde_bytes=len(fde), lsda_bytes=len(parsed["raw"]),
                            filters=parsed["filters"], record=sha(repr([frame[k] for k in uc.FIELDS]).encode())[:16]))
    n = sum(b["byte_controls"] for b in blocks.values())
    raw_size = sum(b["byte_controls"] for b in blocks.values() if b["object_hex"])
    changes = sum(len(b["raw_differences"] or []) for b in blocks.values())
    return dict(work_item=HERE.name, target_sha256=uc.SHA256, probe_manifest=MANIFEST,
                command=CMD, clean_builds=2, object_sha256=sha(data), personality_sha256=sha(runtime),
                blocks=blocks, records=results, wrong_lsda_symbol=wrong_symbol,
                totals=dict(unwind_equal=len(results), physical_comparisons=len(blocks),
                object_bytes=raw_size, raw_object_equal=raw_size-changes, placed_equal=n, compared=n,
                byte_controls=n, twin_redirects=3*len(results), object_redirects=1))


if __name__ == "__main__":
    report = json.dumps(run(), indent=2, sort_keys=True) + "\n"
    if sys.argv[1:] == ["--emit"]:
        print(report, end="")
    else:
        require(len(sys.argv) == 1 and report == (HERE / "records.json").read_text(), "saved records")
        print(HERE.name, uc.SHA256, "PASS", json.loads(report)["totals"])
