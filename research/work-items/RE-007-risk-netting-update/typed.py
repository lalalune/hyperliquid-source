"""#115 netting writeback, typed caller and direct/transitive helper controls."""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from compare import P, elf, frame, instructions, need, uw
from size import compare_pair
from linked import compare_link
from connected import compare_connected
from resolve import resolve
from store_check import read_build, START, SITES, target

ALLOC = Path("research/work-items/RE-008-node115-l1map-entry-global-layouts/candidate.rs")
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j", "4",
         "--manifest-path", "src/node115-risk-leverage-update/Cargo.toml", "-p", "leverage_update_l1"]
RUST = ["rustc", "+1.95.0", "--crate-name", "store", "--edition=2024", "-O",
        "-Coverflow-checks=yes", str(P / "typed.rs")]
FLAGS = ["--crate-type=lib", "-Ccodegen-units=16", "--emit=obj"]
# Expected helper destinations in increasing RELA offset order. No fields masked in the caller.
DEST = {
    0x3cd25c0: [0x3db0ea0, 0x390eca0, 0x455cb20, 0x388e7c0, 0x64df4a0, 0x390eca0, 0x63f0a50, 0x63f0a50],
    0x420adb0: [0x64e6dc0, 0x64768a8, 0x64df830],
    0x4546900: [0x64eabe0, 0x45729b0, 0x45729b0, 0x7d3dad, 0x648f368, 0x64df6b8],
    0x4206f70: [0x3ccaf90, 0x3f15db0, 0x4483500, 0x6482770, 0x64e4ea8, 0x6483e38, 0x64e4ea8,
                0x7c95fa, 0x6484120, 0x6482758, 0x64df6a0],
    0x3ccaf90: [0x3dc1340, 0x3908620, 0x45547e0, 0x3882e00, 0x64df4a0, 0x3908620, 0x63f0a50, 0x63f0a50],
    0x45729b0: [0x64df568] * 9,
    0x455cb20: [],
    0x45547e0: [],
}


def build(root, deps):
    root.mkdir()
    # Reuse only the MIT allocator module, excluding the layout probes.
    text = ALLOC.read_text()
    alloc = root / "allocator.rs"
    alloc.write_text(text[text.index("mod jem {"):text.index("#[path")])
    subprocess.run(RUST + deps + FLAGS + ["--out-dir", root], check=True,
                   env=dict(os.environ, RISK_ALLOCATOR=str(alloc.resolve())))
    return read_build(root, "store")


def placed(body, fields, va):
    data = bytearray(body)
    for r, dest in zip(fields, DEST[va], strict=True):
        off = r["offset"]
        need(r["width"] == 4 and r["addend"] == -4 and r["kind"] in (2, 4, 9)
             and data[off:off+4] == bytes(4), "bad RELA")
        struct.pack_into("<i", data, off, dest - va - off - 4)
    return data


def check(t, builds):
    first, second = builds
    name, = [s for s in first if "5store17h" in s]
    node = uw.load_target()
    names = {START: name}
    saved = []
    for va in [START, *DEST]:
        sym = names[va]
        code, fields, obj = first[sym]
        other, refs, obj2 = second[sym]
        f = frame(obj, sym)
        g = node.frame(va)
        need((code, fields, f) == (other, refs, frame(obj2, sym)), "rebuild")
        raw = t.read(va, t.fde_extent(va))
        need(f["range"] == len(code) and g["range"] == len(raw), "extent")
        diff = [k for k in ("cie", "cfa", "lsda", "sites", "types", "filters", "personality") if f[k] != g[k]]
        print(hex(va), "lengths", len(code), len(raw), "frame differences", diff,
              "LSDA", (f["lsda"] or b"").hex() or "none")
        print("CFA", f["cfa"].hex(), g["cfa"].hex())
        print("object", code.hex())
        print("target", raw.hex())
        item = dict(start=va, end=va+len(raw), source_length=len(code), source_body_sha256=elf.sha(code),
                    target_body_sha256=elf.sha(raw), symbol=sym.split(".llvm.")[0], references=[])
        if va == START:
            ins = instructions(code, 0)
            need((len(code), len(raw), len(ins), len(fields)) == (987, 988, 213, 14), "caller")
            rip = {i.address + i.size - 4: i for i in ins if i.mnemonic == "call" or "rip" in i.op_str}
            need(len(rip) == len(fields) and diff == ["cfa"], "caller frame or operands")
            order = {4: "transition", 5: "resize", 6: "publish"}
            for index, (r, (pc, dest, role, kind)) in enumerate(zip(fields, SITES, strict=True)):
                i = rip[r["offset"]]
                need(order.get(index, role) in r["symbol"] and r["kind"] == (4 if index < 7 else kind)
                     and r["width"] == 4 and r["addend"] == -4 and i.bytes[-4:] == bytes(4)
                     and i.mnemonic == ("lea" if kind == 2 else "call"), "caller edge")
                item["references"].append(dict(r, source_pc=i.address, target_pc=pc, destination=dest))
                if index < 7:
                    names[dest] = r["symbol"].removeprefix(".text.")
                    body = first[names[dest]][0]
                    print("direct", hex(pc), hex(dest), len(body), t.fde_extent(dest), elf.sha(body))
            for pc, pair in {0x2c3: ("cmp", "dword ptr [rsp + 0x10], 2"), 0x2c8: ("je", "0x3ce"),
                             0x316: ("movups", "xmmword ptr [r14], xmm0"), 0x31a: ("mov", "qword ptr [rbp], rax"),
                             0x362: ("je", "0x369"), 0x367: ("je", "0x378")}.items():
                i, = [i for i in ins if i.address == pc]
                need((i.mnemonic, i.op_str) == pair, "caller branch/store")
        else:
            need(not diff and placed(code, fields, va) == raw, "placement or frame")
            metrics = elf.bp.compare(code, raw, elf.strip(fields))
            need(metrics["relocation_qualified"] or metrics["raw_equal"], "helper")
            print("raw equal", metrics["raw_equal_bytes"], "outside", metrics["equal_non_relocation_bytes"],
                  "fields", len(fields), "placed", len(raw))
            for r, dest in zip(fields, DEST[va], strict=True):
                symbol = r["symbol"].removeprefix(".text.")
                if r["kind"] == 4 and symbol in first:
                    need(names.setdefault(dest, symbol) == symbol, "inconsistent callee")
                    print("edge", hex(dest), len(first[symbol][0]), t.fde_extent(dest))
                item["references"].append(dict(r, symbol=symbol.split(".llvm.")[0], destination=dest))
            for j in range(len(code)):
                bad = bytearray(code)
                bad[j] ^= 1
                try:
                    equal = placed(bad, fields, va) == raw
                except ValueError:
                    continue
                need(not equal, "accepted source corruption")
            need(all(t.read(va+i, len(raw)) != raw for i in (-1, 1)), "shift")
            print("rejected", len(code), "single-byte edits and two shifts")
        saved.append(item)
    # Rust symbol hashes and anonymous data labels can depend on the checkout path.
    # Keep the exact labels for both build comparisons, then drop only those suffixes.
    for row in saved:
        for entry in [row, *row["references"]]:
            label = re.sub(r"17h[0-9a-f]{16}E$", "", entry["symbol"])
            entry["symbol"] = re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", label)
    return first[name][0], dict(target_sha256=elf.TARGET_SHA256, records=saved)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = elf.Target()
    print("RE-007 #3916 typed netting", elf.TARGET_SHA256)
    target(t)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        print(*CARGO, "--target-dir <tmp>")
        subprocess.run(CARGO + ["--target-dir", root], check=True)
        dep = root / "release/deps"
        deps = ["-L", "dependency=" + str(dep)]
        for lib in ["indexmap", "leverage_update_sink"]:
            rlib, = dep.glob("lib" + lib + "-*.rlib")
            deps += ["--extern", lib + "=" + str(rlib)]
        print("twice", *RUST, "<locked dependencies>", *FLAGS, "--out-dir <tmp>")
        code, result = check(t, [build(root/n, deps) for n in ("first", "second")])
        compare_pair(t, root, deps)
        compare_link(t, root, deps, RUST, FLAGS, DEST[0x4206f70])
        compare_connected(t, root, deps, RUST, DEST)
        resolve(t, root, deps, RUST, DEST)
        exe = root / "test"
        subprocess.run(RUST + deps + ["--test", "-o", exe], check=True)
        out = subprocess.check_output([exe, "--test-threads=1", "checks::"], text=True)
        print(re.sub(r"finished in [0-9.]+s", "finished", out).strip())
    for name, data in [("typed.bin", code), ("typed.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (P/name).write_bytes(data)
        need((P/name).read_bytes() == data, "typed comparison drift")


if __name__ == "__main__":
    main()
