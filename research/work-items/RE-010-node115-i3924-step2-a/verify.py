#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-010 #3924. Static ELF comparison, runnable tests of the Rust source only."""
import csv
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess as sp
import sys
from tempfile import TemporaryDirectory

import capstone

sys.path.insert(0, str(Path("tools").resolve()))
from byte_progress import compare
from unwind_compare_115 import Object, sections

if not __debug__:
    raise SystemExit("Run with assertions enabled")
P = Path(__file__).resolve().parent.relative_to(Path.cwd())
W = Path("work/i3924-step2-a")
BASE = "08e782023b18634e8586235b0457bd5b641c9e5c"
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DRIVER = P.parent / "RE-001-node115-l1map-payload-inserts/driver.rs"
MAP = Path("src/node115-base/src/l1_map.rs")
OLD = P.parent / "RE-010-node115-i3924-pair-a/records.json"
INVENTORY = P.parent / "RE-010-node115-action-entry-inventory/entries.tsv"
INPUTS = {
    MAP: "92e1b4a9fc789ac6f75a1f50d034b079959c85fdbf2395e54ac895dcf24ac1e2",
    DRIVER: "1e4bad5b92d22b64905b62d4d44c93b6617ae34a9d806dd7e5d98ed39014789d",
    OLD: "71e0f7a7912738b0b3482988b6f24b40dde990dd0ec6852520353c8b6d5945ab",
    INVENTORY: "0a8c885cca084b9fd910b9eb379b9efdcfdbbdcde6c77a36f3692f18b22f3a5b",
}
RUST = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "--edition=2024"]
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ERASE, TREE, TRACK, LEAF = 0x4ddd750, 0x51d7a30, 0x4d348f0, 0x4d28630
METHODS = {ERASE: "StringE6removeC", TREE: "StringE6removeB18_",
           TRACK: "18remove_kv_tracking", LEAF: "14remove_leaf_kv"}
# Observed #115 placements keyed by compiler referent. The comparator never
# reads a target instruction's displacement to set a source field.
DIRECT = {
    "16binary_search_by": 0x57f6200, "9from_iter": 0x5b7cf50,
    "10dying_next": 0x51dcf80, "9wrap_copy": 0x580fcf0,
    "15bulk_steal_left": 0x4c907b0, "16bulk_steal_right": 0x4c9a710,
    "_Unwind_Resume": 0x63f0a50,
}
GOT = {
    "memcmp": 0x64dfb50, "memmove": 0x64df568, "memcpy": 0x64df508,
    "_rjem_sdallocx": 0x64df4a0, "13unwrap_failed": 0x64df830,
    "9panicking5panic": 0x64df730, "9panicking9panic_fmt": 0x64df6b8,
}
# Location line/column or exact literal prefix, separately byte-checked below.
DATA = {
    (614, 42): 0x64a36d0, (618, 9): 0x649a528, (1491, 9): 0x649a648,
    (1876, 5): 0x649a540, (1360, 31): 0x649a510, (1414, 9): 0x649a660,
    "assertion failed: self.height": 0x913418, "assertion failed: match": 0x913599,
    "assertion failed: src.len()": 0x913439, "internal error:": 0x9133db,
    "assertion failed: new_left_len": 0x913627,
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path):
    blob = path.read_bytes() if path.exists() else b""
    if sha(blob) != INPUTS[path]:
        blob = sp.check_output(["git", "show", f"{BASE}:{path}"])
    assert sha(blob) == INPUTS[path], path
    return blob


def i32(data, pos):
    return struct.unpack_from("<i", data, pos)[0]


def decode(data, va):
    ins = {x.address: x for x in CS.disasm(data, va)}
    assert sum(x.size for x in ins.values()) == len(data)
    for x in ins.values():
        if x.mnemonic.startswith("j"):
            assert int(x.op_str, 16) in ins
    return ins


class Target:
    def __init__(self):
        self.image = NODE.read_bytes()
        assert sha(self.image) == SHA
        self.sec = {s["name"]: s for s in sections(self.image)}
        self.hdr = self.sec[".eh_frame_hdr"]["address"]
        head = self.read(".eh_frame_hdr", self.hdr, 12)
        assert head[:4].hex() == "011b033b" and i32(head, 8) == 135313
        assert self.hdr + 4 + i32(head, 4) == self.sec[".eh_frame"]["address"]
        self.frames = {}
        self.slots = {}
        strings = self.section(".dynstr")
        syms = self.section(".dynsym")
        for name in (".rela.dyn", ".rela.plt"):
            for addr, info, add in struct.iter_unpack("<QQq", self.section(name)):
                ty, sym = info & 0xffffffff, info >> 32
                begin = struct.unpack_from("<I", syms, 24 * sym)[0]
                label = strings[begin:strings.index(b"\0", begin)].decode()
                assert addr not in self.slots
                self.slots[addr] = (ty, label, add)
        expected = {0x64df4a0: 0x635de30, 0x64df830: 0x1680c10, 0x64df730: 0x1680e60,
                    0x64df6b8: 0x1680e80, 0x64efa28: 0x5cad7b0}
        for slot, dest in expected.items():
            assert self.slots[slot] == (8, "", dest)
        for sym in ("memcmp", "memmove", "memcpy"):
            assert self.slots[GOT[sym]] == (6, sym, 0)
        plt = self.read(".plt", 0x63f0a50, 6)
        assert plt[:2].hex() == "ff25" and 0x63f0a56 + i32(plt, 2) == 0x64ee178
        assert self.slots[0x64ee178] == (7, "_Unwind_Resume", 0)
        self.dynamic = {hex(k): self.slots[k] for k in sorted({*GOT.values(), 0x64efa28, 0x64ee178})}

    def section(self, name):
        s = self.sec[name]
        return self.read(name, s["address"], s["size"])

    def read(self, name, va, size):
        s = self.sec[name]
        delta = va - s["address"]
        assert 0 <= delta <= s["size"] - size
        off = s["offset"] + delta
        return self.image[off:off + size]

    def function(self, va):
        # Find the header pair, then take length from the PC-relative FDE.
        lo, hi = 0, 135313
        while lo < hi:
            m = (lo + hi) // 2
            at = self.hdr + 12 + 8 * m
            pair = self.read(".eh_frame_hdr", at, 8)
            key = self.hdr + i32(pair, 0)
            if key == va:
                break
            if key < va:
                lo = m + 1
            else:
                hi = m
        else:
            raise ValueError(hex(va))
        fv = self.hdr + i32(pair, 4)
        f = self.read(".eh_frame", fv, 21)
        cv = fv + 4 - i32(f, 4)
        assert cv in (0x103d604, 0xca6ed8)
        cie = self.read(".eh_frame", cv, 24 if cv == 0xca6ed8 else 32)
        assert (cie[9:11] == b"zR" and cie[16] == 27 and f[16] == 0) or (
            cie[9:13] == b"zPLR" and cie[23:25] == bytes([27, 27]) and f[16] == 4)
        assert fv + 8 + i32(f, 8) == va
        body = self.read(".text", va, i32(f, 12))
        self.frames[hex(va)] = dict(pair_va=at, pair=pair.hex(), fde=fv, cie=cv,
            lsda=fv + 17 + i32(f, 17) if f[16] else None, size=len(body), sha256=sha(body))
        return body


def callers(node):
    entries = list(csv.DictReader(pinned(INVENTORY).decode().splitlines(), delimiter="\t"))
    paths = {}
    for copy, wrapper, core, offset in (("timed", 0x5510610, 0x560d850, 0x3f88),
                                        ("recording", 0x55301a0, 0x560d4f0, 0x4af8)):
        row, = [r for r in entries if r["copy"] == copy and r["index"] == "19"]
        assert row["variant"] == "set_display_name" and int(row["wrapper_va"], 16) == wrapper
        w, c = node.function(wrapper), node.function(core)
        assert len(w) == int(row["wrapper_bytes"]) == 2049 and len(c) == 860
        wi, ci = decode(w, wrapper), decode(c, core)
        assert (wi[wrapper + 0x743].mnemonic, wi[wrapper + 0x743].op_str) == ("call", hex(core))
        assert ci[core + 0x1a].op_str == "r13, qword ptr [rcx + 0x10]"
        assert ci[core + 0x1e].mnemonic == "test" and ci[core + 0x1e].op_str == "r13, r13"
        branch = ci[core + 0x21]
        assert (branch.mnemonic, branch.op_str) == ("je", hex(core + 0x86))
        assert ci[core + 0x86].op_str == f"r15, {offset:#x}"
        assert (ci[core + 0x93].mnemonic, ci[core + 0x93].op_str) == ("call", hex(ERASE))
        paths[copy] = dict(wrapper=wrapper, site=wrapper + 0x743, call=w[0x743:0x748].hex(),
                           core=core, zero_test=c[0x1a:0x23].hex(), map_offset=offset,
                           erase_site=core + 0x93, erase_setup=c[0x86:0x98].hex())
    return paths


def build(root, out, units):
    out.mkdir()
    common = RUST + ["--crate-type=lib", "-Copt-level=3", "-Crelocation-model=pie",
                     "-Coverflow-checks=on", f"-Ccodegen-units={units}", "-Csymbol-mangling-version=v0",
                     "--out-dir", str(out)]
    sp.run(common + ["--crate-name=rows", "-Clinker-plugin-lto", P / "rows.rs"], cwd=root, check=True)
    sp.run(common + ["-Cllvm-args=-inline-threshold=275", "-Cllvm-args=-import-instr-limit=100",
                     "-Csave-temps", "--extern", f"rows={out}/librows.rlib", DRIVER], cwd=root, check=True)
    objects = [Object(f.read_bytes()) for f in sorted(out.glob("driver.*.o"))]
    funcs = {}
    for va, needle in METHODS.items():
        hit, = [(o, s, name) for o in objects for names, s, pos, size in o.functions()
                for name in names if needle in name and pos == 0 and len(o.section(s)) == size]
        assert "Ahj14_" in hit[2] and "6string6String" in hit[2]
        funcs[va] = hit
    return objects, funcs


def data_ref(node, objects, obj, index):
    symbol = obj.symbol(index)
    if not obj.syms[index][2]:
        (obj, index), = [(o, j) for o in objects for j, (name, _, sec, _, _) in enumerate(o.syms)
                         if sec and o.text(name) == symbol]
    _, _, sec, off, size = obj.syms[index]
    data = obj.section(sec)
    assert off == 0 and size in (0, len(data))
    if obj.section_name(sec).startswith(".rodata"):
        prefix, = [k for k in DATA if isinstance(k, str) and data.startswith(k.encode())]
        va = DATA[prefix]
        assert not obj.relocations(sec) and node.read(".rodata", va, len(data)) == data
        return va, dict(literal=data.decode())
    assert obj.section_name(sec).startswith(".data.rel.ro")
    zero, n, line, col = struct.unpack("<QQII", data)
    va = DATA[line, col]
    assert zero == 0 and data == node.read(".data.rel.ro", va, 24)
    (pos, (kind, ref, add)), = obj.relocations(sec).items()
    assert (pos, kind, add) == (0, 1, 0)
    _, _, path_sec, at, length = obj.syms[ref]
    path = obj.section(path_sec)[at:at + n]
    ty, label, dest = node.slots[va]
    assert (ty, label, length) == (8, "", n + 1)
    assert path == node.read(".rodata", dest, n)
    return va, dict(location=data.hex(), file=path.decode(), line=line, column=col, relative=hex(dest))


def unwind(node, va, obj, sec):
    target = node.frames[hex(va)]
    f, c, table = (target[k] for k in ("fde", "cie", "lsda"))
    frame = obj.frame(sec, 0)
    assert frame["range"] == target["size"]
    eh, start, end, (cie, _), head = obj._sites[sec, 0]
    fde = obj.section(eh)[start:end]
    fields = obj.relocations(eh)
    assert [k - start for k in sorted(fields) if start <= k < end] == ([8, 17] if table else [8])
    assert [k - head for k in fields if head <= k < head + len(cie)] == ([19] if table else [])
    assert obj.place(fields[start + 8]) == (sec, 0) and fields[start + 8][2] == 0
    cf, cc = bytearray(fde), bytearray(cie)
    struct.pack_into("<Ii", cf, 4, f + 4 - c, va - f - 8)
    lsda = b""
    if table:
        assert frame["personality"] == "rust_eh_personality"
        assert fields[head + 19][::2] == fields[start + 17][::2] == (2, 0)
        slot, offset = obj.place(fields[head + 19])
        kind, sym, add = obj.relocations(slot)[offset]
        assert (kind, obj.symbol(sym), add) == (1, "rust_eh_personality", 0)
        struct.pack_into("<i", cc, 19, 0x64efa28 - c - 19)
        struct.pack_into("<i", cf, 17, table - f - 17)
        ls, pos = obj.place(fields[start + 17])
        assert pos == 0 and not obj.relocations(ls)
        lsda = obj.section(ls)
        assert lsda == node.read(".gcc_except_table", table, len(lsda))
        assert lsda == frame["lsda"].ljust(len(lsda), b"\0")
    assert cc == node.read(".eh_frame", c, len(cc))
    assert cf == node.read(".eh_frame", f, len(cf))
    return dict(cie=cie.hex(), placed_cie=cc.hex(), fde=fde.hex(), placed_fde=cf.hex(),
                lsda=lsda.hex(), sites=frame["sites"])


def relocation(obj, pos, ref):
    kind, index, add = ref
    assert kind in (2, 4, 9) and add == -4
    return dict(offset=pos, width=4, kind=kind, symbol=obj.symbol(index), addend=add)


def place(va, source, fields, target):
    stats = compare(source, target, fields)
    assert stats["relocation_qualified"]
    out = bytearray(source)
    for r in fields:
        i = r["offset"]
        assert source[i:i + 4] == bytes(4) and r["addend"] == -4
        value = r["target_va"] + r["addend"] - va - i
        struct.pack_into("<i", out, i, value)
    assert out == target
    return stats, out


def check_code(node, build_result):
    objects, funcs = build_result
    local = {name: va for va, (_, _, name) in funcs.items()}
    rows = {}
    for va, (obj, sec, name) in funcs.items():
        raw = obj.section(sec)
        target = node.function(va)
        ins = decode(target, va)
        end_fields = {x.address + x.size - 4 - va: x for x in ins.values() if x.size >= 5}
        rels = []
        for at, ref in sorted(obj.relocations(sec).items()):
            r = relocation(obj, at, ref)
            kind, index, _ = ref
            symbol = r["symbol"]
            if kind == 2:
                dest, r["data"] = data_ref(node, objects, obj, index)
            elif kind == 4 and symbol in local:
                dest = local[symbol]
            else:
                choices = DIRECT if kind == 4 else GOT
                dest, = [v for k, v in choices.items() if k in symbol]
            inst = end_fields[at]
            if kind == 4:
                assert (inst.mnemonic, inst.op_str) == ("call", hex(dest))
            else:
                assert "rip" in inst.op_str and va + at + 4 + i32(target, at) == dest
            r.update(target_va=dest, site=hex(inst.address), placed_field=target[at:at + 4].hex())
            rels.append(r)
        stats, placed = place(va, raw, rels, target)
        rows[hex(va)] = dict(start=va, end=va + len(raw), symbol=name, object_sha256=sha(obj.data),
            source_body_sha256=sha(raw), source_hex=raw.hex(), target_hex=target.hex(),
            target_body_sha256=sha(target), relocations=rels, placed_sha256=sha(placed),
            placed_equal=len(placed), unwind=unwind(node, va, obj, sec), **stats)
    for caller, child, offsets in ((ERASE, TREE, [58]), (TREE, TRACK, [265]), (TRACK, LEAF, [292, 606])):
        assert [r["offset"] for r in rows[hex(caller)]["relocations"]
                if r["symbol"] == funcs[child][2] and r["target_va"] == child] == offsets
    assert rows[hex(TREE)]["unwind"]["sites"] == [(0, 429, 0, 0), (429, 40, 471, 0), (469, 32, 0, 0)]
    return rows


def root_flag(rows):
    # On both paths from TRACK to a first call, RDX must still point at
    # the caller's local byte. Stop at each call, before any return clobbers.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    def body(va):
        return bytes.fromhex(rows[hex(va)]["target_hex"])
    track = {x.address: x for x in md.disasm(body(TRACK), TRACK)}
    queue, seen, sites = [TRACK], set(), []
    while queue:
        pc = queue.pop()
        if pc in seen:
            continue
        seen.add(pc)
        x = track[pc]
        if x.mnemonic == "call":
            assert x.op_str == hex(LEAF)
            sites.append(pc)
            continue
        assert not {md.reg_name(i) for i in x.regs_access()[1]} & {"rdx", "edx", "dx", "dl", "dh"}
        if x.mnemonic.startswith("j"):
            queue.append(int(x.op_str, 16))
        if x.mnemonic != "jmp":
            queue.append(pc + x.size)
    assert sorted(sites) == [0x4d34a13, 0x4d34b4d]
    # Selected decoded instructions across the caller, tree fixup and return.
    roles = {
        TREE: {0x51d7b24: "mov byte ptr [rsp + 0xf], 0", 0x51d7b33: "lea rdx, [rsp + 0xf]",
               0x51d7b38: "call 0x4d348f0", 0x51d7b42: "dec qword ptr [rbp + 0x10]",
               0x51d7b50: "cmp byte ptr [rsp + 0xf], 1", 0x51d7b64: "jne 0x51d7ba4",
               0x51d7b94: "mov esi, 0x250"},
        LEAF: {0x4d28641: "mov qword ptr [rsp + 0xc8], rdx", 0x4d2870f: "cmp r9w, 4",
               0x4d28ce7: "mov rbx, qword ptr [rbx]", 0x4d28cea: "test rbx, rbx",
               0x4d28ced: "je 0x4d2917c", 0x4d2917c: "test rax, rax", 0x4d2917f: "jne 0x4d28c53",
               0x4d29185: "mov rax, qword ptr [rsp + 0xc8]", 0x4d2918d: "mov byte ptr [rax], 1"},
    }
    evidence = {}
    for va, checks in roles.items():
        ins = decode(body(va), va)
        for pc, meaning in checks.items():
            x = ins[pc]
            assert f"{x.mnemonic} {x.op_str}" == meaning
            evidence[hex(pc)] = [x.bytes.hex(), meaning]
    return dict(rdx_preserved_to=sorted(sites), visited=len(seen), selected=evidence)


def baseline(prior, funcs):
    control = {}
    for va, size in ((ERASE, 1175), (TREE, 331)):
        obj, sec, name = funcs[va]
        source = obj.section(sec)
        assert len(source) == size
        rs = [relocation(obj, i, ref) for i, ref in sorted(obj.relocations(sec).items())]
        if va == TREE:
            old = prior["support"][hex(TREE)]
            assert old["size"] == size and old["sha256"] == sha(source)
            assert old["fields"] == [r["offset"] for r in rs] and "OccupiedEntry" in rs[1]["symbol"]
        control[hex(va)] = dict(symbol=name, size=size, source_hex=source.hex(), sha256=sha(source),
                                relocations=rs, comparison_mode="extent-mismatch")
    return control


def negatives(row, short):
    src, tgt = (bytes.fromhex(row[k]) for k in ("source_hex", "target_hex"))
    fields = row["relocations"]

    def reject(s=src, t=tgt, rs=fields):
        try:
            place(TREE, s, rs, t)
        except (ValueError, AssertionError):
            return
        raise ValueError("accepted a corrupted body or relocation")

    for i in range(len(tgt)):
        b = bytearray(tgt)
        b[i] ^= 1
        reject(t=b)
    reject(s=short)
    reject(t=tgt[:-1])
    reject(t=tgt + b"\0")
    reject(rs=fields[:-1])
    for i in range(len(fields)):
        reject(rs=fields[:i] + [dict(fields[i], offset=fields[i]["offset"] - 1)] + fields[i + 1:])
    # A different valid removal helper. The relocation mask alone accepts it.
    b = bytearray(tgt)
    struct.pack_into("<i", b, 265, LEAF - TREE - 269)
    assert compare(src, b, fields)["relocation_qualified"]
    reject(t=b)
    reject(rs=[dict(r, target_va=LEAF) if r["target_va"] == TRACK else r for r in fields])
    return dict(bit_flips=len(tgt), wrong_extent=3, missing_field=1, moved_fields=len(fields),
                wrong_target=1, wrong_binding=1, masked_only_accepts_redirect=True)


def candidate(row):
    rec = str(P / "records.json")
    return {"schema_version": 1, "windows": [dict(
        id="node115-i3924-display-tree-remove-51d7a30", component="action-dispatch",
        dependency="rust-alloc", target="node115", start=TREE, end=row["end"],
        label="BTreeMap::remove for the 20-byte key and owned display-name value (0x51d7a30)",
        target_body_sha256=row["target_body_sha256"], source_kind="sysroot-crate rebuild",
        boundary_basis="Full .eh_frame FDE and rustc 1.95.0 STT_FUNC, direct call from 0x4ddd789, "
                       "10 checked RELA fields, same-build remove_kv_tracking and remove_leaf_kv",
        source=dict(path=str(P / "remove.hex"), encoding="hex", offset=0, length=row["bytes"],
                    body_sha256=row["source_body_sha256"]),
        evidence=rec, relocations=dict(path=rec, pointer=["functions", hex(TREE), "relocations"]))]}


def main():
    if sys.argv[1:] not in ([], ["--record"]):
        raise SystemExit("use --record only for first capture")
    W.mkdir(parents=True, exist_ok=True)
    os.environ.update(TMPDIR=str(W.resolve()), CARGO_NET_OFFLINE="true", LC_ALL="C")
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    print(P.name, "#3924 base", BASE, "node #115", SHA)
    print("Python", sys.version.split()[0], "Capstone", capstone.__version__)
    version = sp.check_output(RUST[:2] + ["-vV"], text=True).strip()
    print(version, flush=True)
    assert "59807616e1fa2540724bfbac14d7976d7e4a3860" in version
    node = Target()
    paths = callers(node)
    prior = json.loads(pinned(OLD))
    assert prior["node115"] == SHA
    with TemporaryDirectory(dir=W) as tmp:
        root = Path(tmp).resolve()
        for path in (MAP, DRIVER, P / "rows.rs"):
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_bytes(pinned(path) if path in INPUTS else path.read_bytes())
        control = baseline(prior, build(root, root / "control", 8)[1])
        print("8 CGU control: L1Map 1175 vs 823, BTreeMap 331 vs 501, prior callee hash reproduced")
        rows = check_code(node, build(root, root / "first", 5))
        assert rows == check_code(node, build(root, root / "second", 5))
        assert rows[hex(ERASE)]["source_hex"] == prior["source_hex"]
        assert "tree_remove" in prior["relocations"][0]["symbol"]
        print("Two 5 CGU builds agree. Raw object hashes, complete functions, references and unwind records checked.")
        for addr, r in rows.items():
            print(addr, r["bytes"], "raw", r["raw_equal_bytes"], "outside", r["equal_non_relocation_bytes"],
                  "fields", len(r["relocations"]), "placed", r["placed_equal"])
        tree = rows[hex(TREE)]
        tests = negatives(tree, bytes.fromhex(control[hex(TREE)]["source_hex"]))
        print("Rejected", tests, flush=True)
        sp.run(RUST + ["--test", "-Copt-level=2", "-Ccodegen-units=1", P / "rows.rs", "-o", "cases"],
               cwd=root, check=True)
        sp.run([root / "cases", "--test-threads=1", "--nocapture"], cwd=root, check=True)
    record = dict(base=BASE, node115=SHA, compiler=version, inputs={str(k): v for k, v in INPUTS.items()},
                  rows_rs=sha((P / "rows.rs").read_bytes()), callers=paths, frames=node.frames,
                  dynamic=node.dynamic, control8=control, functions=rows, controls=tests, root_flag=root_flag(rows),
                  new_dependency_window=hex(TREE), new_first_party_bytes=0)
    dis = decode(bytes.fromhex(tree["target_hex"]), TREE)
    tsv = "".join(f"{a:#x}\t{x.bytes.hex()}\t{x.mnemonic} {x.op_str}".rstrip() + "\n" for a, x in dis.items())
    outputs = {"records.json": json.dumps(record, indent=2, sort_keys=True) + "\n", "target.tsv": tsv,
               "remove.hex": tree["source_hex"] + "\n", "candidate.json": json.dumps(candidate(tree), indent=2, sort_keys=True) + "\n"}
    for name, text in outputs.items():
        if sys.argv[1:]:
            (P / name).write_text(text)
        assert (P / name).read_bytes() == text.encode(), name
        print(sha(text.encode()), name)


if __name__ == "__main__":
    main()
