"""RE-007 #3916. Rebuild the #115 netting writeback and check its full FDE."""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from create import HERE, PRIOR, create, once
from fixtures import fixtures
from compare import elf, frame, instructions, need, uw
from connected import place
from size import location
from store_check import START, SITES, read_build, target
from typed import CARGO, DEST, RUST

RUSTC = RUST[:-1]
FLAGS = ["--crate-type=lib", "-Ccodegen-units=16", "--emit=obj",
         "-Cllvm-args=-enable-gvn-hoist", "-Cllvm-args=-gvn-hoist-max-depth=4"]
ROLES = ["L1Map", "perp_default_leverage", "insert_entry", "insert_mut",
         "transition", "resize", "update_leverage"]
EDGES = [dest for _, dest, _, _ in SITES]
MATCHED = {START: EDGES, 0x3cd25c0: DEST[0x3cd25c0], 0x4546900: DEST[0x4546900]}


def build(src, out, deps, flags):
    out.mkdir()
    cmd = RUSTC + [src] + deps + flags + ["--remap-path-prefix", f"{src.parent}=netting",
                                         "--out-dir", out]
    subprocess.run(cmd, check=True, env=dict(os.environ, RISK_ALLOCATOR=str(src.parent / "allocator.rs")))
    functions = read_build(out, "store")
    caller, = [name for name in functions if "5store17h" in name]
    return caller, functions


def extent_controls(src, root, deps):
    # Only refresh the moved qty module path in the previous MIT source.
    typed = (PRIOR / "typed.rs").read_text(encoding="utf-8")
    typed = once(typed, "/src/qty.rs", "/src/qtys/mod.rs")
    typed = re.sub(r'#\[path = "([^"]+)"\]', lambda m: f'#[path = "{(PRIOR / m[1]).resolve()}"]', typed)
    old = src.parent / "previous.rs"
    old.write_text(typed, encoding="utf-8")
    for label, path, count in [("previous", old, 987), ("no-hoist", src, 993)]:
        name, functions = build(path, root / label, deps, FLAGS[:3])
        code, fields, _ = functions[name]
        if label == "previous":
            need(code == (PRIOR / "typed.bin").read_bytes(), "prior mismatch drift")
        need(len(code) == count, "negative extent")
        print(label, len(code), len(instructions(code, 0)), "instructions", len(fields), "fields", elf.sha(code))


def check_layout(ins):
    # Target offsets from the first instruction, independent of source relocation data.
    checks = {
        0x036: ("cmp", "dword ptr [rsp + 0xb0], 1"),
        0x0cc: ("mov", "eax, dword ptr [rcx + rax + 0x18]"),
        0x0d9: ("mov", "dword ptr [rsp + 0x48], eax"),
        0x140: ("mov", "rbp, qword ptr [rsp + 0x68]"),
        0x19a: ("mov", "rbp, qword ptr [r15 + 0x10]"),
        0x19e: ("mov", "r13d, dword ptr [r15 + 4]"),
        0x259: ("xor", "r13d, r13d"),
        0x25c: ("xor", "ebp, ebp"),
        0x25e: ("mov", "rax, qword ptr [rsp + 0x160]"),
        0x2b3: ("mov", "qword ptr [rsp], rax"),
        0x2fc: ("mov", "rax, qword ptr [rsp + 0x98]"),
        0x304: ("movups", "xmmword ptr [r15 + 0x30], xmm3"),
        0x309: ("movups", "xmmword ptr [r15 + 0x20], xmm2"),
        0x30e: ("movups", "xmmword ptr [r15 + 0x10], xmm1"),
        0x322: ("add", "r12, 0x20"),
        0x341: ("mov", "rdi, qword ptr [rbx + 0x18]"),
        0x35f: ("test", "r13d, r13d"),
        0x364: ("cmp", "r13d, r15d"),
    }
    for offset, expected in checks.items():
        i = ins[START + offset]
        need((i.mnemonic, i.op_str) == expected, f"layout at {i.address:#x}")
    print("target layout and commit instructions", len(checks))


def read_data(path, symbol):
    """PC32 may name a local section or a data symbol from another codegen unit."""
    if symbol.startswith("."):
        return path, symbol
    found = []
    for obj in path.parent.glob("*.o"):
        with obj.open("rb") as f:
            e = ELFFile(f)
            syms = e.get_section_by_name(".symtab").get_symbol_by_name(symbol) or []
            for s in syms:
                if s["st_shndx"] != "SHN_UNDEF":
                    sec = e.get_section(s["st_shndx"])
                    need(s["st_value"] == 0 and s["st_size"] == sec["sh_size"], "data extent")
                    found.append((obj, sec.name))
    answer, = found
    return answer


def operands(path, fields, ins, src):
    """Cross-check each emitted operand with the corresponding decoded instruction."""
    items = []
    for j, (r, (pc, dest, role, kind)) in enumerate(zip(fields, SITES, strict=True)):
        i = ins[pc]
        off = r["offset"]
        expected_kind = 4 if j < len(ROLES) else kind
        need(r["kind"] == expected_kind and r["width"] == 4 and r["addend"] == -4, "RELA")
        need(pc + i.size - 4 == START + off, "field position")
        item = dict(pc=hex(pc), instruction=i.bytes.hex(), destination=hex(dest))
        if kind == 2:
            need(i.mnemonic == "lea" and i.disp_offset == i.size - 4 and i.disp_size == 4, "lea")
            obj, section = read_data(path, r["symbol"])
            need(section.startswith(role), "data role")
            if dest == 0x7c624d:
                with obj.open("rb") as f:
                    message = ELFFile(f).get_section_by_name(section).data()
                need(message == b"Out of bounds access", "bounds literal")
                item["message"] = message.decode()
            else:
                file, line, column = location(obj, section)
                expected_file, token = {
                    0x647dc88: ("map.rs", "expect"),
                    0x64768a8: ("store.rs", "unwrap"),
                    0x6483eb0: ("store.rs", "unwrap"),
                }[dest]
                need(file == ("netting/" + expected_file).encode(), "source filename")
                text = (src.parent / expected_file).read_text(encoding="utf-8").splitlines()[line - 1]
                need(text[column - 1:].startswith(token), "source Location")
                item["source_location"] = [file.decode(), line, column]
        else:
            name = ROLES[j] if j < len(ROLES) else role
            need(i.mnemonic == "call" and name in r["symbol"], "function role")
            if j < len(ROLES):
                need(i.imm_size == 4 and i.operands[0].imm == dest, "direct call")
            else:
                need(i.disp_size == 4 and pc + i.size + i.disp == dest, "indirect call")
            item["role"] = name
        items.append(item)
    return items


def normalized(symbol):
    # Compare original names across builds first. Only presentation omits
    # rustc/LLVM/anonymous hashes that can encode the temporary directory.
    label = re.sub(r"17h[0-9a-f]{16}E$", "", symbol.split(".llvm.")[0])
    return re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", label)


def frame_differences(f, g):
    return sorted(k for k in f if k != "start" and f[k] != g[k])


def controls(t, raw, code, fields, f, g):
    mask = {i for r in fields for i in range(r["offset"], r["offset"] + r["width"])}
    for j in range(len(raw)):
        damaged = bytearray(raw)
        damaged[j] ^= 1
        metrics = elf.bp.compare(code, damaged, elf.strip(fields))
        need(metrics["relocation_qualified"] == (j in mask), "mask boundary")
        need(place(code, fields, START, EDGES, {}) != damaged, "accepted target mutation")
        damaged = bytearray(code)
        damaged[j] ^= 1
        try:
            same = place(damaged, fields, START, EDGES, {}) == raw
        except ValueError:
            need(j in mask, "unexpected invalid field")
        else:
            need(not same, "accepted source mutation")
    for j, r in enumerate(fields):
        changed = EDGES.copy()
        changed[j] += 1
        try:
            same = place(code, fields, START, changed, {}) == raw
        except ValueError:
            need(EDGES.count(EDGES[j]) > 1, "unexpected shared binding")
        else:
            need(not same, "accepted wrong binding")
        bad = fields.copy()
        bad[j] = dict(r, addend=-3)
        try:
            place(code, bad, START, EDGES, {})
        except ValueError:
            pass
        else:
            raise ValueError("accepted wrong addend")
    for delta in (-1, 1):
        need(t.read(START + delta, len(code)) != raw, "accepted shift")
    for key in ("cie", "cfa"):
        bad = bytearray(f[key])
        bad[-1] ^= 1
        need(frame_differences(dict(f, **{key: bytes(bad)}), g) == [key], "accepted unwind edit")
    print("rejected CIE and CFA edits")
    print("rejected 988 source and 988 target byte edits, 14 binding and 14 addend edits, two shifts")
    print("mask alone accepts exactly", len(mask), "of the target edits")


def serial(frame):
    return {k: (v.hex() if isinstance(v, bytes) else v) for k, v in frame.items()}


def compare(t, ins, src, first, second):
    name, functions = first
    repeat_name, repeat = second
    need(name == repeat_name, "symbol drift")
    node = uw.load_target()
    names = {START: name}
    bindings, records = {}, []
    for va in [START, *EDGES[:7]]:
        symbol = names[va]
        body, fields, obj = functions[symbol]
        other, refs, obj2 = repeat[symbol]
        f, g = frame(obj, symbol), node.frame(va)
        need((body, fields, f) == (other, refs, frame(obj2, symbol)), "second build")
        raw = t.read(va, t.fde_extent(va))
        need(f["range"] == len(body) and g["range"] == len(raw), "symbol and FDE")
        diff = frame_differences(f, g)
        print(hex(va), "source", len(body), elf.sha(body), "target", len(raw), elf.sha(raw),
              "fields", len(fields), "frame differences", diff)
        item = dict(start=va, end=va+len(raw), symbol=normalized(symbol), source_length=len(body),
                    source_body_sha256=elf.sha(body), target_body_sha256=elf.sha(raw),
                    frame_differences=diff, source_fields=len(fields))
        records.append(item)
        if va not in MATCHED:
            need(len(body) != len(raw), "unexpected equal-length helper")
            continue
        need(not diff and place(body, fields, va, MATCHED[va], bindings) == raw, "placement or unwind")
        metrics = elf.bp.compare(body, raw, elf.strip(fields))
        need(metrics["relocation_qualified"], "non-relocation mismatch")
        item.update(metrics, target_unwind=serial(g), placed_sha256=elf.sha(raw),
                    relocations=elf.resolve([dict(r, symbol=normalized(r["symbol"])) for r in fields], raw, va))
        print("raw", metrics["raw_equal_bytes"], "outside", metrics["equal_non_relocation_bytes"],
              "placed", len(raw), "CFA", f["cfa"].hex())
        print("object", body.hex())
        print("target", raw.hex())
        if va == START:
            need((len(raw), len(ins), metrics["raw_equal_bytes"], metrics["non_relocation_bytes"])
                 == (988, 215, 939, 932), "extent or mask")
            need(all(g[k] is None for k in ("personality", "lsda", "sites", "types", "filters")), "unwind")
            item["source_offset"] = 0  # body.bin contains the writeback alone.
            item["instructions"] = len(ins)
            item["operands"] = operands(obj, fields, ins, src)
            need(item["operands"] == operands(obj2, refs, ins, src), "second-build data")
            for site, field in zip(item["operands"], fields, strict=True):
                print(site["pc"], site["instruction"], field["offset"], field["kind"],
                      site["destination"], site.get("role", site.get("message", site.get("source_location"))))
            controls(t, raw, body, fields, f, g)
            for r, dest in zip(fields[:7], EDGES[:7], strict=True):
                names[dest] = r["symbol"].removeprefix(".text.")
    return functions[name][0], records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print("RE-007 #3916 netting writeback node #115", elf.TARGET_SHA256)
    t = elf.Target()
    raw, ins = target(t)
    check_layout(ins)
    print("VA", hex(START), hex(START + len(raw)), "file", hex(t.text["offset"] + START - t.text["addr"]))
    print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp).resolve()
        cargo = CARGO.copy()
        cargo[cargo.index("-j") + 1] = "1"
        print(*cargo, "--target-dir <tmp>")
        subprocess.run(cargo + ["--target-dir", root], check=True)
        dep = root / "release/deps"
        deps = ["-L", "dependency=" + str(dep)]
        for lib in ("indexmap", "leverage_update_sink"):
            rlib, = dep.glob("lib" + lib + "-*.rlib")
            deps += ["--extern", lib + "=" + str(rlib)]
        src = create(root / "netting")
        print("controls", *RUSTC, "<src>/{previous,store}.rs <locked deps>", *FLAGS[:3],
              "--remap-path-prefix <src>=netting --out-dir <out>")
        extent_controls(src, root, deps)
        print("twice", *RUSTC, "<src>/store.rs <locked deps>", *FLAGS,
              "--remap-path-prefix <src>=netting --out-dir <out>")
        builds = [build(src, root / name, deps, FLAGS) for name in ("one", "two")]
        code, records = compare(t, ins, src, *builds)
        print("fixture", *RUSTC, "<src>/{tables,vectors}.rs <locked deps> --cfg replay -o <exe>")
        fixtures(src, RUSTC, deps)
    result = dict(target_sha256=elf.TARGET_SHA256, records=records)
    for name, blob in [("body.bin", code), ("records.json", (json.dumps(result, indent=2)+"\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(blob)
        need((HERE / name).read_bytes() == blob, f"{name} drift")


if __name__ == "__main__":
    main()
