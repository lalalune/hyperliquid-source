"""Static linked comparison of ABCI account and slot updates on node #115."""
import argparse
import io
from pathlib import Path
import shutil
import struct
import subprocess as sp
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = HERE.parent
sys.path.insert(0, str(WORK / "RE-009-i3923-abci-lthash-update"))
sys.path.insert(0, str(WORK / "RE-009-node115-abci-config-readers"))
import harness as h
import update as u
from update import require, sha, SHA

CARGO = "cargo +1.95.0 build --release --offline --locked -j2 -p blake3 --target-dir target"
CMD = ("rustc +1.95.0 --edition=2021 -O -Coverflow-checks=true -Clto=thin "
       "-Ccodegen-units=16 -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all "
       "linked.rs --extern blake3={lib} -L dependency={deps}")
START, END = 0x3c28d80, 0x3c29085
CALLERS = [(0x38c2a40, 0x38c2cfb), (0x434d2c0, 0x434d652)]
XOF, ACCOUNT, SLOT = 0x36c6100, 0x3c29090, 0x3c29370
GRAPH = {
    START: [ACCOUNT, XOF]*2, 0x3c27ba0: [ACCOUNT, XOF],
    0x3c287d0: [SLOT, XOF]*2, 0x3c27a20: [SLOT, XOF], 0x3c27d10: [SLOT, XOF],
    ACCOUNT: [0x3d9e820, 0x3d102b0], SLOT: [0x43bee90, 0x3d9e820, 0x3d102b0],
    XOF: [0x160bee0, 0x160b3a0, 0x160ab60, 0x1609f60],
}
SYMS = {
    START: "change", 0x3c27ba0: "remove_account", 0x3c287d0: "update",
    0x3c27a20: "remove_slot", 0x3c27d10: "remove_batch",
    ACCOUNT: "13account_entry17h", SLOT: "10slot_entry17h", XOF: "6expand17h",
    0x43bee90: "10slot_value17h", 0x3d9e820: "6concat17h", 0x3d102b0: "drop_in_place",
    0x160bee0: "6detect17h", 0x160b3a0: "6Hasher6update17h",
    0x160ab60: "12final_output17h", 0x1609f60: "4fill17h",
}


def inputs():
    base = (u.BASE/"probe.rs").read_text(encoding="utf-8")
    require(sha(base.encode()) == "224a74360a0e6aecd9d342eba397510d8ccab69749f18c102b47dcd9d64fcb1a", "probe")
    source = base.replace(u.OLD, "self.bytes = updated_bytes(self.bytes, v.len() as u64);")
    xof = (WORK/"RE-002-node115-dep-vendored-crates-blake3-proof/expand.rs").read_text(encoding="utf-8")
    require(sha(xof.encode()) == "3789433a5d3ae8727da1def754dea4be4e3599b1ca764b6fbafc93c215315629", "XOF")
    for name, body in [("slot_entry", (HERE/"entry.rs").read_text(encoding="utf-8")),
                       ("account_entry", (HERE/"account.rs").read_text(encoding="utf-8")),
                       ("expand", xof.split("#[inline(never)]")[1].split("#[no_mangle]")[0])]:
        i = source.index("unsafe fn " + name + "(")
        source = source[:i] + body + source[source.index("#[inline(never)]", i):]
    return (source.replace("unsafe { expand(v) }", "expand(v)") +
            (u.HERE/"count.rs").read_text(encoding="utf-8") + (HERE/"change.rs").read_text(encoding="utf-8"))


def inspect_change(t, fn, row):
    native = t.body(START)
    for caller, site in CALLERS:
        require(any(i.address == site and i.mnemonic == "call" and dest == START
                    for i, dest in u.edges(t, caller, t.body(caller)).values()), "caller")
    dests = [0x3d48970, 0x64df4a0, ACCOUNT, XOF, ACCOUNT, XOF, 0x3d49a60]
    require([int(r.get("slot", r["node"]), 16) for r in row["bindings"]] == dests and
            t.relative[0x64df4a0] == 0x635de30, "change destinations")
    require("account_read" in row["bindings"][0]["symbol"] and
            "store_account" in row["bindings"][-1]["symbol"], "database helpers")
    require(len(native) == END-START and len(fn.relocations) == 7, "extent")
    for rel in fn.relocations:
        pos = rel["offset"]
        bad = bytearray(native)
        bad[pos] ^= 1
        require(rel["kind"] in (4, 9) and rel["addend"] == -4 and
                u.compare(fn.body, bad, fn.relocations)["relocation_qualified"] and
                u.edges(t, START, bad)[pos][1] != u.edges(t, START, native)[pos][1], "field control")
    require(any(i.address == 0x3c2907e and i.mnemonic == "call" and i.op_str == "qword ptr [rax]"
                for i in t.disassemble(START, native)), "dynamic error cleanup")
    for pos in (0, 0xcf, 0xe0, 0x107, 0x1c8, 0x22f, 0x23a, 0x28f, 0x2fe):
        bad = bytearray(native)
        bad[pos] ^= 1
        require(not u.compare(fn.body, bad, fn.relocations)["relocation_qualified"], "body control")
    for bad in (native[:-1], native+b"\0"):
        try:
            u.compare(fn.body, bad, fn.relocations)
        except ValueError:
            continue
        raise ValueError("accepted wrong length")
    row["callers"] = CALLERS
    row["unwind"] = u.lt.frame(t, START, ELFFile(io.BytesIO(fn.obj.data)), ".text.change")


def links(elf, rows, addresses, code):
    relative = {r["r_offset"]: r["r_addend"] for r in
                elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 8}
    calls = []
    for va, expected in GRAPH.items():
        found = []
        for binding in rows[hex(va)]["bindings"]:
            if not binding["node"].startswith("0x"):
                continue
            target = int(binding["node"], 16)
            if target not in addresses:
                continue
            off = binding["offset"]
            got = binding["kind"] in h.GOT
            size = 2 if got else 1
            require(code[va][off-size:off] == (b"\xff\x15" if got else b"\xe8"), "call opcode")

            def dest(data):
                field = addresses[va]+off+4+struct.unpack_from("<i", data, off)[0]
                return relative.get(field) if got else field

            require(dest(code[va]) == addresses[target], "wrong linked call")
            bad = bytearray(code[va])
            bad[off] ^= 1
            require(dest(bad) != addresses[target], "call control")
            calls.append((va+off-size, target, addresses[va]+off-size, addresses[target]))
            found.append(target)
        require(found == expected, (hex(va), found, expected))
    return calls


def build(node, t, source, control=False):
    with TemporaryDirectory(dir="work") as path:
        p = Path(path)
        for f in ["Cargo.toml", "Cargo.lock"]:
            shutil.copy(HERE/f, p/f)
        (p/"linked.rs").write_text(source, encoding="utf-8")
        (p/"allocator.rs").write_text(u.lt.PROBE.read_text(encoding="utf-8").split("use std::io::")[0], encoding="utf-8")
        sp.run(CARGO.split(), cwd=p, check=True)
        deps = Path("target/release/deps")
        lib, = (p/deps).glob("libblake3-*.rlib")
        cmd = CMD.format(lib=deps/lib.name, deps=deps)
        sp.run(cmd.split(), cwd=p, check=True)
        paths = list(p.glob("linked.linked*.rcgu.o")) + list(p.glob("linked.blake3*.rcgu.o"))
        funcs = h.functions(paths, "", strict=False)
        if control:
            fn, = [f for f in funcs if f.name == "change"]
            offsets = [r["offset"] for r in fn.relocations]
            print("inline input control", len(fn.body), sha(fn.body), list(map(hex, offsets)))
            require(h.match(node, START, fn) is None, "inline input matched")
            return
        with (p/"linked").open("rb") as stream:
            elf = ELFFile(stream)
            text = elf.get_section_by_name(".text")
            symbols = elf.get_section_by_name(".symtab")
            addresses, code, rows = {}, {}, {}
            for va, token in SYMS.items():
                fn, = [f for f in funcs if token in f.name and len(f.body) == len(node.body(va))]
                row = h.match(node, va, fn)
                require(row and row["consistent"], hex(va))
                if va == START:
                    inspect_change(t, fn, row)
                    body = fn.body
                if va == XOF:
                    iv = [r for r in row["bindings"] if r["kind"] == 2]
                    require([r["node"] for r in iv] == ["0x457ae0", "0x457af0"] and
                            [len(bytes.fromhex(r["literal"])) for r in iv] == [32, 16], "IV halves")
                sym, = symbols.get_symbol_by_name(fn.name)
                addr = sym["st_value"]
                i = addr-text["sh_addr"]
                data = text.data()[i:i+sym["st_size"]]
                require(h.byte_progress.compare(fn.body, data, fn.relocations)["relocation_qualified"],
                        "linked code "+hex(va))
                addresses[va], code[va] = addr, data
                row.update(linked_va=addr, linked_sha256=sha(data))
                rows[hex(va)] = row
            calls = links(elf, rows, addresses, code)
            return dict(target=SHA, source_sha256=sha(source.encode()), cargo=CARGO,
                        command=cmd, rows=rows, calls=calls), body


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    node, target = h.Node(), u.Target()
    for va in SYMS:
        require(target.fdes[va]["end"] == va + len(node.body(va)) and
                target.body(va) == node.body(va), "decoded FDE extent")
    source = inputs()
    result, body = build(node, target, source)
    print(SHA, CARGO, result["command"], sep="\n", flush=True)
    require((result, body) == build(node, target, source), "rebuild drift")
    for k, row in result["rows"].items():
        print(k, row["comparison"])
    for call in result["calls"]:
        print("target and probe", *map(hex, call))
    print("two builds, 23 displaced-call edits, 7 field edits, 9 instruction edits, two wrong lengths rejected")
    control = source.replace("let next = account_entry(k, v);\n    t.mix::<true>(next);",
                             "t.mix::<true>(account_entry(k, v));")
    require(source != control, "control substitution")
    build(node, target, control, control=True)
    register(result, body, args.register)


def register(result, body, write):
    files = {"result.json": h.dump(result), "body.bin": body}
    pins = {str((HERE/k).relative_to(u.ROOT)): sha(v) for k, v in files.items()}
    evidence, code = pins
    window = dict(id="node115-fp-abci-lthash-account-3c28d80", component="abci", target="node115",
                  start=START, end=END, label="ABCI LtHash account replacement (0x3c28d80)",
                  target_body_sha256=result["rows"][hex(START)]["target_body_sha256"], evidence=evidence,
                  source_kind="Independent Rust 1.95.0 LtHash account update with linked row and XOF",
                  boundary_basis="Complete node #115 .text FDE and ELF STT_FUNC with matching CFI",
                  relocations=dict(path=evidence, pointer=["rows", hex(START), "relocations"]),
                  source=dict(path=code, encoding="binary", offset=0, length=len(body), body_sha256=sha(body)))
    registry = u.load()
    hits = [w for w in registry["windows"] if w["target"] == "node115"
            and w["end"] > START and w["start"] < END]
    if write:
        require(not hits or hits == [window], "overlap")
        for k, v in files.items():
            (HERE/k).write_bytes(v)
        u.upsert_windows([window], shard="research/byte-windows/fp-abci.json", evidence=pins)
    else:
        hit, = hits
        while hit != window and "prior_candidate" in hit:
            hit = hit["prior_candidate"]
        require(hit == window, "registry drift")
        for k, v in files.items():
            require((HERE/k).read_bytes() == v, k)
        require(all(registry["evidence_sha256"][k] == v for k, v in pins.items()), "pins")
    print("PASS", pins)


if __name__ == "__main__":
    main()
