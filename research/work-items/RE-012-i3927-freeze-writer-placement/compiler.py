# SPDX-License-Identifier: MIT
"""Compile only independently reconstructed source. No captured input here."""
from hashlib import sha256
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
LLC = ["llc", "-trap-unreachable", "-no-trap-after-noreturn", "-O3", "-function-sections",
       "-data-sections", "-x86-relax-relocations=false", "-relocation-model=pic", "-filetype=obj"]
WRITER = "7OutcomeNCNvBK_9w_4fcb5900EB4_"
DIGEST = "9b8f5b4ee748464422af86b3fa07ad02127c2e98dd06c5797eed6cf274f6d3de"


def lower(module):
    match = re.search(r'^define [^\n]*lock5enter[^\n]*freezes.*?^}\n', module, re.M | re.S)
    if not match or sha256(re.sub(r"\.llvm\.\d+", "", match[0]).encode()).hexdigest() != DIGEST:
        raise ValueError("unexpected post-ThinLTO writer")
    # One-based lines in the digest-checked function. Rename numeric values so
    # the instruction order can change without changing the SSA references.
    lines = [""] + match[0].splitlines(True)
    # Materialize the mutex address on the sampled path only. The empty
    # tied-operand constraint emits no instruction and preserves the pointer.
    lines[537] = (lines[42].replace("%36 =", "%mutex =") +
                  '  %36 = call ptr asm "", "={r12},0"(ptr %mutex)\n' + lines[537])
    lines[42] = ""
    # Copy the 12 initialized timestamp bytes from the unscheduled record.
    lines[333] = """  %head = load i64, ptr %185, align 8
  %end = getelementptr inbounds nuw i8, ptr %185, i64 8
  %tail = load i32, ptr %end, align 8
  %dst = getelementptr inbounds nuw i8, ptr %16, i64 8
  store i32 %tail, ptr %dst, align 4
  store i64 %head, ptr %16, align 4
"""
    lines[359] = lines[359].replace("icmp eq i64 %190, %178", "icmp eq i64 %178, %190")
    # Store the flag before the height, then the timestamp after the scalars.
    lines[425:429] = lines[427:429] + lines[425:427]
    lines[421:435] = lines[424:435] + lines[421:424]
    # Outcome drop and slow mutex unlock share a panic-in-cleanup landing
    # pad. Both candidate destinations filter all exceptions and abort.
    if lines[571:575] != [line.replace("%323", "%302") for line in lines[640:644]]:
        raise ValueError("cleanup pads differ")
    lines[584] = lines[584].replace("unwind label %322", "unwind label %301")
    body = re.sub(r'%(\d+)\b|^(\d+):', lambda m: f'%v{m[1]}' if m[1] else f'v{m[2]}:',
                  "".join(lines), flags=re.M)
    return module[:match.start()] + body + module[match.end():]


def compile_writer(folder):
    if subprocess.check_output(["llvm-config", "--version"], text=True).strip() != "23.1.5":
        raise ValueError("need LLVM 23.1.5")
    bc, = (folder / "target/release/deps").glob(
        "profiled_locks*.profiled_locks*-cgu.00.rcgu.thin-lto-after-pm.bc")
    module = subprocess.check_output(["llvm-dis", bc, "-o", "-"], text=True)
    ir = lower(module)
    lib = folder / "preferences.so"
    flags = subprocess.check_output(["llvm-config", "--cxxflags", "--ldflags", "--libs"],
                                    text=True).split()
    subprocess.run(["clang++", "-DNDEBUG", "-shared", "-fPIC", HERE / "preferences.cpp",
                    "-o", lib, *flags], check=True)
    return subprocess.check_output([*LLC, "-load", lib, "-regalloc=freeze-prefs",
                                    "-o", "-"], input=ir.encode())
