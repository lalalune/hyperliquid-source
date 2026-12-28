"""RE-009 #3923. Static comparison of the current-signer debit. MIT."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

import capstone

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-004-node115-open-order-row"
row = runpy.run_path(str(BASE / "verify.py"))
worker = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-round-return/verify.py"))
d = worker["d"]
VA, SIZE, WORKER = 0x2a8aa70, 252, 0x22ed900
LOC = 0x644ac20
row["LOCATIONS"][LOC] = ("/indexmap/src/map.rs", 820, 30)
BIND = row["BINDINGS"][1:3] + [(2, row["DATA"], LOC), row["BINDINGS"][-1]]
BUILD = [*row["BUILD"], "--offline", "-j", "3"]


def build(source):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(BASE / name, root / name)
        (root / "src").mkdir()
        (root / "src/lib.rs").write_text((BASE / "src/lib.rs").read_text(encoding="utf-8") + "\n" + source, encoding="utf-8")
        print(*BUILD)
        subprocess.run(BUILD, cwd=root, check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=str(root.resolve() / "target")))
        subprocess.run(["ar", "x", "target/release/libopen_order_row.rlib"], cwd=root, check=True)
        return [f.read_bytes() for f in sorted(root.glob("*.o"))]


def read(node, va, size):
    pos = node.offset(va)
    return node.blob[pos:pos + size]


def frames(node, objects, name):
    def split(buf, start):
        size, back = struct.unpack_from("<II", buf, start)
        cie = start + 4 - back
        n, = struct.unpack_from("<I", buf, cie)
        return buf[cie:cie+n+4], buf[start:start+size+4]

    section = ".text." + name
    obj, = [o for o in map(d.Object, objects) if section in o.data]
    pc, = [at for at, kind, sym, a in obj.relocations(".eh_frame")
           if (kind, sym, a) == (2, section, 0)]
    cie, src = split(obj.data[".eh_frame"], pc-8)
    stream = worker["p"].stream
    stream.START = VA
    addr = stream.native_frame(node)
    native_cie, linked = split(node.blob, node.offset(addr))
    assert native_cie == cie and cie[9:12] == b"zR\0"
    assert struct.unpack_from("<iIB", src, 8) == (0, SIZE, 0)
    assert struct.unpack_from("<i", linked, 8)[0] + addr + 8 == VA
    assert src[:4] == linked[:4] and src[12:] == linked[12:]
    return dict(address=hex(addr), cie=cie.hex(), object_fde=src.hex(), native_fde=linked.hex())


def compare(node, objects):
    assert node.exact_fde(VA) == (VA, VA + SIZE)
    code, name, rel = row["extract"](objects, "5debit17h", SIZE, BIND)
    target = read(node, VA, SIZE)
    metrics = row["validate"](code, target, VA, rel)
    for i in range(SIZE):
        bad = bytearray(target)
        bad[i] ^= 1
        try:
            row["validate"](code, bad, VA, rel)
        except ValueError:
            continue
        raise ValueError(f"surviving corruption {i}")
    placed = bytearray(code)
    for r in rel:
        at = r["offset"]
        struct.pack_into("<i", placed, at, int(r["target_va"], 16) - VA - at - 4)
    assert placed == target
    assert node.relative()[0x64df620] == 0x1680cbf
    n, line, col = struct.unpack("<QII", read(node, LOC+8, 16))
    assert (line, col) == (820, 30)
    assert read(node, node.relative()[LOC], n).endswith(b"/indexmap/src/map.rs")

    # A second specialization must bind the very same hash and find symbols.
    label, start, end, bindings, _ = row["FUNCTIONS"][0]
    assert node.exact_fde(start) == (start, end)
    other, _, fields = row["extract"](objects, label, end-start, bindings)
    sibling = row["validate"](other, read(node, start, end-start), start, fields)
    assert [x["symbol"] for x in fields[1:3]] == [x["symbol"] for x in rel[:2]]
    helpers = []
    for r in rel[:2]:
        symbol = r["symbol"].removeprefix(".text.")
        va = int(r["target_va"], 16)
        _, stop = node.exact_fde(va)
        local, = [length for o in map(d.Object, objects) for s, _, _, length in o.functions if s == symbol]
        helpers.append(dict(va=hex(va), local=local, native=stop-va))
    candidates = [pc for pc in node.starts if node.fde_ends[pc] == pc + SIZE]
    matches = [pc for pc in candidates
               if d.compare(code, read(node, pc, SIZE), rel)["relocation_qualified"]]
    assert matches == [VA]
    return dict(start=VA, end=VA+SIZE, symbol=name, source_offset=0, source_length=SIZE,
                source_body_sha256=d.digest(code), target_body_sha256=d.digest(target),
                target_hex=target.hex(), relocations=rel, comparison=metrics, sibling=sibling,
                helpers=helpers, unwind=frames(node, objects, name), candidates=len(candidates)), code


def path(node):
    # Check the two distinct keys on the normal path and the cleanup boundaries.
    insns, frames = {}, {}
    for start, size in [(WORKER, 2125), (0x3c3f5a0, 477), (0x2308120, 479),
                        (0x23856c0, 552), (0x2bf1e90, None)]:
        _, end = node.exact_fde(start)
        assert size is None or end - start == size
        raw = read(node, start, end-start)
        frames[hex(start)] = [hex(end), d.digest(raw)]
        insns.update(d.decode(raw, start))

    expected = {
        0x22ed922: "mov r14, qword ptr [rsi]",
        0x22eda35: "lea rdi, [rsp + 0xb0]",
        0x22eda3d: "lea rsi, [r14 + 0xd88]",
        0x22eda44: "mov rcx, r14",
        0x22eda47: "call qword ptr [rip + 0x41f74f3]",
        0x22eda95: "lea rax, [rbp + 1]",
        0x22edaab: "je 0x22edd31",
        0x22edadf: "jne 0x22edb09",
        0x22edb5f: "mov esi, 2",
        0x22edba7: "lea rbp, [rsp + 0xb2]",
        0x22edbaf: "lea r13, [rsp + 0xb0]",
        0x22edbb7: "lea r15, [rsp + 0x190]",
        0x22edbbf: "mov r12, qword ptr [rip + 0x41f7382]",
        0x22edbd3: "call 0x2308120",
        0x22edbdd: "cmp rsi, 2",
        0x22edbe1: "jne 0x22edc30",
        0x22edc1e: "lea rcx, [rax + 0x28]",
        0x22edc27: "lea rdx, [rax + 0x18]",
        0x22edc33: "call 0x23856c0",
        0x22edc38: "test rax, rax",
        0x22edc3b: "je 0x22edcb6",
        0x22edc3d: "mov ecx, dword ptr [rax + 0x10]",
        0x22edc40: "mov dword ptr [rsp + 0x1a0], ecx",
        0x22edc47: "movups xmm0, xmmword ptr [rax]",
        0x22edc4a: "movaps xmmword ptr [rsp + 0x190], xmm0",
        0x22edc52: "cmp qword ptr [rdx], 0",
        0x22edc56: "je 0x22edbd8",
        0x22edc58: "mov rdi, r13",
        0x22edc5b: "lea rsi, [r14 + 0xd88]",
        0x22edc62: "mov rdx, r15",
        0x22edc65: "call r12",
        0x22edc68: "cmp word ptr [rsp + 0xb0], 0x1a2",
        0x22edc72: "jne 0x22edbd0",
        0x22edc78: "mov eax, dword ptr [rbp + 0x10]",
        0x22edc7b: "mov dword ptr [rsp + 0x60], eax",
        0x22edc7f: "movups xmm0, xmmword ptr [rbp]",
        0x22edc83: "movaps xmmword ptr [rsp + 0x50], xmm0",
        0x22edc88: "mov edx, 1",
        0x22edc8d: "mov rdi, r14",
        0x22edc90: "lea rsi, [rsp + 0x50]",
        0x22edc95: "call 0x2a8aa70",
        0x22edc9a: "cmp word ptr [rsp + 0xb0], 0x1a2",
        0x22edca4: "jne 0x22edbd0",
        0x22edcaa: "jmp 0x22edbd8",
        0x22ede0b: "call 0x2c71eb0",
        0x22ee0bd: "cmp word ptr [rsp + 0xb0], 0x1a2",
        0x22ee0c7: "je 0x22ee0e4",
        0x22ee0d1: "call 0x2308120",
        0x22ee0e9: "call 0x2301f80",
        0x2385891: "lea rax, [rdx + rdx*4]",
        0x2385895: "lea rax, [rcx + rax*4]",
        0x2385899: "add rax, 0xb8",
        0x238589f: "shl rdx, 4",
        0x23858a3: "add rdx, rcx",
        0x3c3f6ee: "mov eax, dword ptr [rbp + 0x4c]",
        0x3c3f6f1: "mov dword ptr [r12 + 0x12], eax",
        0x3c3f6f6: "movups xmm0, xmmword ptr [rbp + 0x3c]",
        0x3c3f6fa: "movups xmmword ptr [r12 + 2], xmm0",
        0x3c3f700: "mov ax, 0x1a2",
        0x3c3f75f: "mov ax, 0x95",
        0x3c3f763: "mov word ptr [r12], ax",
        0x230812e: "add eax, -0x3d",
        0x2308131: "cmp eax, 0x9b",
        0x230813c: "lea rcx, [rip - 0x1d1e3ab]",
        0x2308143: "movsxd rax, dword ptr [rcx + rax*4]",
        0x2308274: "add rsp, 8",
        0x2308278: "pop rbx",
        0x2308279: "pop r14",
        0x230827b: "ret",
        0x2bf26ef: "call 0x2a8aa70",
    }
    anchors = {}
    for pc, want in expected.items():
        ins = insns[pc]
        assert (ins.mnemonic + " " + ins.op_str).strip() == want, hex(pc)
        anchors[hex(pc)] = [ins.bytes.hex(), want]
        changed = bytearray(ins.bytes)
        changed[-1] ^= 1
        single = list(d.DECODER.disasm(changed, pc))
        assert len(single) != 1 or (single[0].mnemonic + " " + single[0].op_str).strip() != want, hex(pc)
    slots = {}
    for pc, slot, target in [(0x22eda47, 0x64e4f40, 0x3c3f780),
                             (0x22edbbf, 0x64e4f48, 0x3c3f5a0)]:
        ins = insns[pc]
        assert pc + ins.size + struct.unpack("<i", ins.bytes[-4:])[0] == slot
        assert node.relative()[slot] == target
        slots[hex(slot)] = hex(target)
    base = 0x5e9d98
    entry = read(node, base + 4*(0x95-61), 4)
    assert 0x2308143 - 0x1d1e3ab == base
    assert base + struct.unpack("<i", entry)[0] == 0x2308274
    lsda = worker["call_sites"](node)
    for site, dest in [(0x22edbd3, 0x22ee0e1), (0x22edc33, 0x22ee0e1),
                       (0x22edc65, 0x22ee0e1), (0x22edc95, 0x22ee0ba)]:
        assert [(pad, act) for lo, hi, pad, act in lsda["rows"] if lo <= site < hi] == [(dest, 0)]
    print(len(anchors), "anchors and mutations, two dynamic slots, miss arm", entry.hex(),
          "and four exception routes checked")
    return dict(extents=frames, anchors=anchors, slots=slots, miss_entry=entry.hex(), worker_lsda=lsda)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = d.read_target(args.target.read_bytes())
    print("RE-009 #3923 node #115 Linux x86-64", d.SHA, "Capstone", capstone.__version__)
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    assert "release: 1.95.0\n" in version and "host: x86_64-unknown-linux-gnu\n" in version
    print(version.strip())
    source = (HERE / "debit.rs").read_text(encoding="utf-8")
    record, code = compare(node, build(source))
    assert (record, code) == compare(node, build(source))
    other = build(source.replace("before[1]", "before[2]"))
    wrong, _, fields = row["extract"](other, "5debit17h", SIZE, BIND)
    diff = d.compare(wrong, read(node, VA, SIZE), fields)
    assert not diff["relocation_qualified"]
    print(record["comparison"], record["helpers"], record["unwind"]["address"])
    print("same size FDEs", record["candidates"], "1 qualified, 252/252 bit flips rejected")
    print("adjacent word", diff)
    inputs = {f: d.digest((BASE / f).read_bytes()) for f in ("Cargo.toml", "Cargo.lock", "src/lib.rs")}
    result = dict(target_sha256=d.SHA, upstream=inputs, source_sha256=d.digest(source.encode()),
                  build=BUILD, records=[record], adjacent_word=diff, path=path(node))
    for name, data in [("body.bin", code), ("compiled.json", (json.dumps(result, indent=2)+"\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name


if __name__ == "__main__":
    main()
