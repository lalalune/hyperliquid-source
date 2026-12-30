"""RE-010 #3924. HIP3 row Vec clone, unplaced rustc code only."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import unwind_compare_115 as unwind
import x86_115

WINDOW_PREFIX = "node115-hip3-vector-clone-"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
SOURCE = HERE / "rows.rs"
START = 0x23224f0
PARENT = 0x29467e0
SITE = 0x2947b2b
FLAGS = ["--edition=2021", "-O", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
         "--crate-type=bin", "--emit=obj", "--crate-name=probe", "-Clto=thin", "-Ccodegen-units=8"]
check = unwind.require


def sha(b):
    return hashlib.sha256(b).hexdigest()


def fields(elf, sc):
    rel = elf.get_section_by_name(".rela" + elf.get_section(sc).name)
    check(rel["sh_info"] == sc, "relocation owner")
    syms = elf.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        yield dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                   symbol=name.split(".llvm.")[0], addend=r["r_addend"])


def build(deps, source):
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        (out / "rows.rs").write_text(source, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "-Ldependency=" + str(deps),
                        "--extern", "tikv_jemallocator=" + str(lib), "rows.rs"], cwd=out, check=True)
        found = []
        for path in sorted(out.glob("probe.probe.*.rcgu.o")):
            data = path.read_bytes()
            obj = unwind.Object(data)
            elf = ELFFile(io.BytesIO(data))
            for names, sc, off, n in obj.functions():
                if "clone_rows" in names:
                    text = elf.get_section(sc)
                    check(off == 0 and n == text.data_size, "function extent")
                    found.append((text.data(), list(fields(elf, sc)), obj.frame(sc, off)))
        result, = found
        return result


CALLS = [(33, 0x64df480, "_rjem_malloc", 0x6355830),
         (171, 0x64df498, "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error", 0x141e264)]


def compare(code, raw, rel, start=START, size=175, calls=CALLS):
    check(len(raw) == len(code) == size, "extent")
    stats = byte_progress.compare(raw, code, rel)
    check(stats["relocation_qualified"], "text mismatch")
    for r, (offset, dest, token, _) in zip(rel, calls, strict=True):
        check((r["offset"], r["width"], r["kind"], r["addend"]) == (offset, 4, 9, -4), "field")
        check(token == r["symbol"], "symbol")
        check(code[offset-2:offset] == bytes.fromhex("ff15"), "indirect call")
        check(start+offset+4+struct.unpack_from("<i", code, offset)[0] == dest, "slot")
    return stats


def caller(block):
    check(len(block) == 13 and block[:9] == bytes.fromhex("488dbc24c0000000e8"), "result and call")
    check(SITE+5+struct.unpack_from("<i", block, 9)[0] == START, "destination")


def mutations(checker, body):
    for i in range(len(body)+2):
        if i < len(body):
            bad = bytearray(body)
            bad[i] ^= 1
        else:
            bad = body[:-1] if i == len(body) else body + b"\0"
        try:
            checker(bad)
        except ValueError:
            continue
        raise ValueError("accepted mutation " + str(i))


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start, end = row["start"], row["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label="HIP3 Vec clone with 56-byte rows",
            component="foundation", dependency="rust-alloc", target="node115",
            start=start, end=end, target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, HIP3 caller, rustc symbol and unwind",
            source_kind="Rust 1.95.0 alloc specialization", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"], length=end-start,
                        body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def dispatch(image, upper):
    # Only the empty +0x88 path and the nonnegative vector capacity case.
    if upper:
        parent, length = 0x5201f30, 0x18a0
        outer, arm, empty, arg = 0x91dfb4, 0x52025dd, 0x5202a57, 0x5202a5d
        selector, inner, branch, dest = 0x5202ab2, 0x91dffc, 0x5203319, 0x5b454c0
        dispatch_at, zero_at = 0x5201f4a, 0x52025e7
    else:
        parent, length = PARENT, 0x1810
        outer, arm, empty, arg = 0x5fe548, 0x2946ff9, 0x294759c, 0x29475a1
        selector, inner, branch, dest = 0x29475e3, 0x5fe590, 0x2947b23, START
        dispatch_at, zero_at = 0x294684f, 0x2947008
    check(image.frame(parent)["range"] == length, "parent")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    instructions = {i.address: i for i in md.disasm(image.body(parent, length), parent)}
    parts = []

    def trace(at, expected):
        start = at
        for text in expected:
            i = instructions[at]
            check(i.mnemonic + " " + i.op_str == text, hex(at))
            at += i.size
        parts.append(dict(start=start, code=image.body(start, at-start).hex()))
        return at

    def table(at, base, index, target):
        trace(at, [f"lea rcx, [rip - {at+7-base:#x}]", "movsxd rax, dword ptr [rcx + rax*4]",
                   "add rax, rcx", "jmp rax"])
        offset = image._offset(".rodata", base+index*4)
        data = image.data[offset:offset+4]
        check(base+struct.unpack("<i", data)[0] == target and target in instructions, "table entry")
        parts.append(dict(base=base, index=index, entry=data.hex()))

    if upper:
        trace(dispatch_at-3, ["movzx eax, byte ptr [rsi]"])
    else:
        trace(dispatch_at-5, ["movzx eax, byte ptr [r12]"])
    table(dispatch_at, outer, 17, arm)
    src, count, high = ("r14", "r15", "r13") if upper else ("r12", "r13", "rbp")
    prefix = [] if upper else ["mov qword ptr [rsp], r13"]
    end = trace(arm, prefix + [f"mov {count}, qword ptr [{src} + 0x88]", f"test {count}, {count}"])
    check(end == zero_at, "length branch")
    trace(end, [f"je {empty:#x}"])
    check(trace(empty, ["mov r12d, 1" if upper else "mov ebx, 1"]) == arg, "empty join")
    trace(arg, [f"lea rsi, [{src} + 8]", f"movabs {high}, 0x8000000000000000",
                "mov rax, qword ptr [rsi]", f"lea rcx, [{high} + 7]", "cmp rax, rcx", f"jne {selector:#x}"])
    end = trace(selector, ["mov rcx, rax", f"xor rcx, {high}", "test rax, rax",
                           "mov eax, 5", "cmovs rax, rcx"])
    table(end, inner, 5, branch)
    output = 0xa0 if upper else 0xc0
    trace(branch, [f"lea rdi, [rsp + {output:#x}]", f"call {dest:#x}"])
    return dict(parent=parent, end=parent+length, parts=parts)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    image = unwind.load_target()
    check(sha(image.data) == x86_115.SHA256, "node")
    target = ROOT / "work/RE-010-node115-evm-handlers/target"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--release", "--locked",
                    "-j", "4", "-p", "ad_val_ref"], cwd=HARNESS, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
    deps = target / "release/deps"
    source = SOURCE.read_text(encoding="utf-8")
    raw, rel, frame = build(deps, source)
    check((raw, rel, frame) == build(deps, source), "repeat build")
    target_frame = image.frame(START)
    reason = unwind.cause(frame, target_frame)
    check(reason == "equal", "frame " + reason)
    code = image.body(START, target_frame["range"])
    stats = compare(code, raw, rel)
    for _, slot, _, fn in CALLS:
        check(image.slots[slot] == hex(fn), "GOT referent")
    check(image.frame(PARENT)["range"] == 0x2947ff0-PARENT, "parent extent")
    block = image.body(SITE-8, 13)
    caller(block)
    mutations(caller, block)
    mutations(lambda b: compare(b, raw, rel), code)
    controls = []
    for before, after, outcome in [
            ("tail: (u8, u8)", "tail: [u8; 2]", "different"),
            ("block: ([u8; 16], u8)", "block: ([u8; 16], bool)", "equal"),
            ("rows[..rows.len()].to_vec()", "rows.clone()", "longer")]:
        check(source.count(before) == 1, "control substitution")
        alt, fields_, other = build(deps, source.replace(before, after))
        if outcome == "equal":
            check((alt, fields_, other) == (raw, rel, frame), "ambiguous field")
        elif outcome == "longer":
            check((alt, fields_, other) == build(deps, source.replace(before, after)), "repeat twin")
            twin = 0x5b454c0
            want = image.frame(twin)
            check(unwind.cause(other, want) == "equal", "twin frame")
            body = image.body(twin, want["range"])
            calls = [(offset, *CALLS[index][1:]) for offset, index in [(38, 1), (59, 0), (214, 1)]]
            comparison = compare(body, alt, fields_, twin, 218, calls)
            mutations(lambda b: compare(b, alt, fields_, twin, 218, calls), body)
            sibling = dict(start=twin, target_frame=want, target_hex=body.hex(), bindings=calls,
                           comparison=comparison)
            print(hex(twin), comparison, "existing window, no new credit")
        else:
            check(len(alt) == len(raw) and fields_ == rel, "tail extent and operands")
            check(not byte_progress.compare(alt, code, fields_)["relocation_qualified"], "tail mismatch")
        controls.append(dict(before=before, after=after, source_hex=alt.hex(), relocations=fields_,
                             frame=other, result=outcome))
        print(outcome, len(alt), "bytes", len(fields_), "fields")
    record = dict(start=START, end=START+len(raw), source_offset=0, source_body_sha256=sha(raw),
                  target_body_sha256=sha(code), target_hex=code.hex(), symbol="clone_rows",
                  relocations=rel, comparison=stats, compiled_frame=frame, target_frame=target_frame,
                  bindings=CALLS, caller=dict(start=PARENT, end=0x2947ff0, site=SITE, block_hex=block.hex()))
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    doc = dict(target_sha256=x86_115.SHA256, rust=rust, flags=FLAGS, records=[record],
               source_sha256=sha(SOURCE.read_bytes()), lock_sha256=sha((HARNESS/"Cargo.lock").read_bytes()),
               controls=controls, sibling=sibling, paths=[dispatch(image, upper) for upper in (False, True)])
    for file, data in [("census.json", (json.dumps(doc, indent=2, default=bytes.hex)+"\n").encode()),
                       ("bodies.bin", raw)]:
        if args.write:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
    print(HERE.name, x86_115.SHA256, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(rust.strip())
    print(hex(START), hex(START+len(raw)), stats, "frame", reason)
    print("Repeat equal. Rejected 393 text mutations, 13 caller mutations and six size changes.")


if __name__ == "__main__":
    main()
