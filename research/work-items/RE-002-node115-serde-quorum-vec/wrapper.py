#!/usr/bin/env python3
"""Select a prelink policy per whole Rust codegen unit before normal ThinLTO."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


def require(test, why):
    if not test:
        raise RuntimeError(why)


def disasm(path):
    return subprocess.check_output(["llvm-dis", path, "-o", "-"]).decode()


def policy(ir):
    names = re.findall(r"^define [^@]*@([^ (]*)", ir, re.M)
    rows = []
    for h in ("10AbciDigest", "6L1Hash"):
        def choose(tag):
            name, = [s for s in names if tag in s and "14HashHardQuorum" in s and h in s]
            return name
        caller = choose("13drop_in_placeTy")
        target = choose("13drop_in_placeINtC")
        vector, = [s for s in names if all(t in s for t in ("3VecTy", "4Drop4drop",
                                                            "14HashHardQuorum", h))]
        require("alloc" in vector, "Vec drop unit")
        body, = re.findall(r"^define [^@\n]*@" + caller + r"\(.*?^}", ir, re.S | re.M)
        require("call void @" + target + "(" in body, "typed field destructor")
        rows.append(f"hypothesis: '{target}' will not be inlined into '{caller}' at callsite {caller}:0;")
    return "\n".join(rows) + "\n"


def library(cmd, out):
    deps = Path(cmd[cmd.index("--out-dir") + 1])
    require("linker-plugin-lto" in cmd, "prelink bitcode required")
    args = cmd + ["-Csave-temps", "-Cdebuginfo=line-tables-only"]
    subprocess.run(args, check=True, close_fds=False)
    raw, = deps.glob("alt_state_decode-*.09.rcgu.no-opt.bc")
    advisor = out/"advice.txt"
    advisor.write_text(policy(disasm(raw)))
    alt = out/"replay"
    alt.mkdir()
    args[args.index("--out-dir") + 1] = str(alt)
    subprocess.run(args + ["-Cllvm-args=-cgscc-inline-replay=" + str(advisor),
                           "-Cllvm-args=-cgscc-inline-replay-format=Line",
                           "-Cllvm-args=-cgscc-inline-replay-scope=Module"],
                   check=True, close_fds=False, stderr=(alt/"rustc.log").open("w"))
    proposal, = alt.glob("alt_state_decode-*.09.rcgu.o")
    original = deps/proposal.name
    require(original.read_bytes() != proposal.read_bytes(), "unchanged unit")
    require(proposal.read_bytes()[:4] == original.read_bytes()[:4] == b"BC\xc0\xde", "LLVM bitcode")
    require(raw.read_bytes() == (alt/raw.name).read_bytes(), "unoptimized IR changed")
    archive, = deps.glob("libalt_state_decode-*.rlib")
    chosen = out/archive.name
    shutil.copyfile(archive, chosen)
    subprocess.run(["ar", "r", chosen, proposal], check=True)
    members = subprocess.check_output(["ar", "t", archive])
    require(subprocess.check_output(["ar", "t", chosen]) == members, "archive membership")
    for name in members.decode().splitlines():
        expected = proposal.read_bytes() if name == proposal.name else subprocess.check_output(
            ["ar", "p", archive, name])
        require(subprocess.check_output(["ar", "p", chosen, name]) == expected, name)
    require(proposal.name.encode() in members.splitlines(), "missing unit")


def main(cmd):
    out = Path(os.environ["CARGO_TARGET_DIR"])
    if "--crate-name" in cmd:
        name = cmd[cmd.index("--crate-name") + 1]
        if name == "alt_state_decode":
            library(cmd, out)
            return
        if name == "alt_state_decode_bin":
            index, = [i for i, arg in enumerate(cmd) if arg.startswith("alt_state_decode=")]
            chosen = out/Path(cmd[index].split("=", 1)[1]).name
            require(chosen.is_file(), "missing prelink input")
            cmd[index] = "alt_state_decode=" + str(chosen)
    os.execvp(cmd[0], cmd)


if __name__ == "__main__":
    main(sys.argv[1:])
