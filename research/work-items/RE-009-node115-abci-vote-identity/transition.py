"""Cross-check the two output ABIs against their node #115 producers and consumers."""
import argparse
import json
from pathlib import Path
import subprocess
from vote import (CALLERS, HERE, PREV, ROOT, Target, compare, extract, location, mutations,
                  operands, require, sha)


def build(out):
    # Use vote.py's existing package build and generated displaced-entry types.
    deps = out / "release/deps"
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    boundary = (PREV / "tracker_boundary.rs").read_text()
    require(boundary.count("clock: [u64; 2]") == 1, "limits input")
    (out / "clock_boundary.rs").write_text(boundary.replace("clock: [u64; 2]", "clock: [u32; 3]"))
    src = (out / "votes.rs").read_text()
    src = (src[:src.index("#[cfg(replay)]")] + (HERE / "transition.rs").read_text()
           + src[src.index("#[inline(never)]\npub fn record"):])
    src = src.replace("fn main() {", """fn main() {
    black_box(schedule as *const ());
    black_box(prune as *const ());""")
    (out / "clock_votes.rs").write_text(src)
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes"]
    bridge = out / "libclock.rlib"
    subprocess.run([*cmd, "-Ccodegen-units=1", "-Clto=off", "--crate-type=rlib", "--crate-name",
                    "bridge", "-Cembed-bitcode=yes", out / "clock_boundary.rs", "-o", bridge],
                   cwd=ROOT, check=True)

    def compile_one(folder, file, *opts):
        dest = out / folder
        dest.mkdir(exist_ok=True)
        for f in dest.glob("boundary.boundary.*.rcgu.o"):
            f.unlink()
        subprocess.run([*cmd, "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jem}",
                        "--extern", f"bridge={bridge}", "-Csave-temps", "-Clto=thin", "--crate-name",
                        "boundary", file, "--out-dir", dest, *opts], cwd=ROOT, check=True)

    compile_one("clock-map", HERE / "clock.rs", "-Ccodegen-units=8")
    for mode, kind, _, _ in CALLERS:
        compile_one(f"clock-{mode}-{kind}", out / "clock_votes.rs", "--cfg", mode, "--cfg", kind,
                    "-Ccodegen-units=3", "-Cllvm-args=-import-instr-limit=160")


def observe(t, start, expected):
    native = t.body(start)
    actual = {i.address - start: i.mnemonic + " " + i.op_str for i in t.disassemble(start, native)}
    for off, instruction in expected.items():
        require(actual.get(off) == instruction, (hex(start+off), actual.get(off), instruction))
    return dict(start=start, end=start+len(native), sha256=sha(native),
                instructions={hex(start+off): s for off, s in expected.items()})


def producers(t):
    result = []
    for addr in (0x2daf740, 0x4dbe1e0):
        result.append(observe(t, addr, {
            0x11: "mov qword ptr [rsp + 8], rcx",
            0x1c: "mov qword ptr [rsp + 0x68], rdi",
            0x2e6: "mov rdx, qword ptr [rsp + 8]",
            0x2eb: "mov ecx, dword ptr [rsi + 8]",
            0x2ee: "mov rax, qword ptr [rsp + 0x68]",
            0x2f3: "mov dword ptr [rax + 8], ecx",
            0x2f6: "mov rcx, qword ptr [rsi]",
            0x2f9: "mov qword ptr [rax], rcx",
            0x2fc: "mov rcx, qword ptr [rdx]",
            0x2ff: "mov qword ptr [rsi], rcx",
            0x302: "mov ecx, dword ptr [rdx + 8]",
            0x305: "mov dword ptr [rsi + 8], ecx",
            0x43e: "mov rax, qword ptr [rsp + 0x68]",
            0x443: "mov dword ptr [rax], 0",
        }))
    for addr in (0x28ac490, 0x28aced0, 0x5376540, 0x5376f80):
        result.append(observe(t, addr, {
            0x17: "mov r13, rdi",
            0x90e: "mov rax, qword ptr [rsp + 0x90]",
            0x916: "mov qword ptr [r13 + 0x10], rax",
            0x91a: "movups xmm0, xmmword ptr [rsp + 0x80]",
            0x922: "movups xmmword ptr [r13], xmm0",
            0x927: "mov rax, r13",
        }))
    return result


def bind_advance(t, at, kind, fields, native):
    # Operand addresses include the 24-byte offset of the LazyLock state.
    prune = 0x28ac490 if kind == "l1" else 0x28aced0
    expected = [
        (0x64f01d8, "6CONFIG"), (0x643b2c0, ".data.rel.ro."), (0x2daf740, "8schedule"),
        (0x643b2d8, ".data.rel.ro."), (prune, "5prune"), (0x64df4a0, "_rjem_sdallocx"),
        (0x64f01c0, "6CONFIG"), (0x64f01d8, "6CONFIG"), (0x63fe250, ".data.rel.ro."),
        (0x63fe278, ".data.rel.ro."), (0x64df9f0, "once5futex"),
    ]
    locations = {0x643b2c0: "hash_signature_tracker.rs:174:42",
                 0x643b2d8: "hash_signature_tracker.rs:184:22", 0x63fe278: "once.rs:219:20"}
    calls = {0x64df4a0: 0x635de30, 0x64df9f0: 0x5c87d50}
    refs = operands(t.disassemble(at, native), at, at + len(native))
    require(set(refs) == {r["offset"] for r, _ in fields}, "external operand positions")
    for (r, ref), (addr, token) in zip(fields, expected, strict=True):
        require(refs[r["offset"]][1] == addr and token in ref, ref)
        require(r["addend"] == (20 if addr == 0x64f01d8 else -4), ref)
        if addr in calls:
            require(r["kind"] == 9 and t.relative[addr] == calls[addr], ref)
        elif addr in (0x2daf740, prune):
            require(r["kind"] == 4, ref)
        else:
            require(r["kind"] == 2, ref)
        if addr in locations:
            require(location(t, addr) == locations[addr], ref)
    return [dict(offset=off, target=hex(dest)) for off, (_, dest) in refs.items()]


def audit(out, write):
    t = Target()
    result = dict(target_sha256=sha(t.data), producers=producers(t), comparisons=[])
    raw = bytearray()

    def check(folder, symbol, at, role, kind):
        _, name, body, fields = extract(out / folder, symbol)
        native = t.body(at)
        r = dict(role=role, kind=kind, start=at, end=at+len(native),
                 target_sha256=sha(native), source_offset=len(raw), source_length=len(body),
                 source_sha256=sha(body), symbol=name, fields=[dict(row, symbol=s) for row, s in fields])
        raw.extend(body)
        if len(body) != len(native):
            require(role == "live" and len(body) == 1262 and len(native) == 1260, role)
            r["status"] = "extent-mismatch"
        else:
            relocs = [row for row, _ in fields]
            comparison = r["comparison"] = compare(body, native, relocs)
            require(comparison["relocation_qualified"] == (role == "advance"), role)
            if role == "advance":
                mutations(t, at, body, native, relocs)
                r["bindings"] = bind_advance(t, at, kind, fields, native)
                r["status"] = "already-registered"
            else:
                # The compiler fields need not coincide with native operands.
                # A failed comparison grants no identity or matching-byte credit.
                r["status"] = "different-instructions"
        result["comparisons"].append(r)
        print(hex(at), role, kind, len(body), len(native), r["status"], sha(body))

    for mode, kind, start, _ in CALLERS:
        folder = f"clock-{mode}-{kind}"
        check(folder, "6record17h", start, mode, kind)
        if mode == "live":
            at = 0x27605d0 if kind == "l1" else 0x27604d0
            observe(t, start, {0x45b: f"call {at:#x}"})
            check(folder, "7advance17h", at, "advance", kind)
        else:
            prune = 0x5376540 if kind == "l1" else 0x5376f80
            observe(t, start, {
                0x48a: "lea rdi, [rsp + 0xd8]", 0x492: "call 0x4dbe1e0",
                0x4bf: "sub rsp, 8", 0x4ca: "lea rdi, [rsp + 0xe0]",
                0x4de: f"call {prune:#x}", 0x4e3: "add rsp, 0x10",
                0x4e7: "mov rsi, qword ptr [rsp + 0xd8]",
                0x4f4: "mov rdi, qword ptr [rsp + 0xe0]", 0x4fc: "shl rsi, 3",
            })
    for start, mode in ((0x2daf740, "live"), (0x4dbe1e0, "replay")):
        check("clock-map", "12insert_clock17h", start, "clock-map", mode)
    for name, data in (("transition.bin", raw), ("transition.json", (json.dumps(result, indent=2)+"\n").encode())):
        path = HERE / name
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--reuse", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not args.reuse:
        build(args.out.resolve())
    audit(args.out.resolve(), args.write)
