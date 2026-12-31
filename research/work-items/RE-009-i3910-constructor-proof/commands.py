"""Replay three Cargo-built libraries without changing their emitted crate IDs.

Reproduction only. The original experiment and its path-change control used
unmodified Cargo. This file takes no target addresses, node or fit score.
"""
from pathlib import Path
import json
import re
import shlex
import subprocess
import sys

assert __debug__
HERE = Path(__file__).resolve().parent
COMMANDS = HERE/"cargo-rustc.json"
NAMES = ("node115_db", "db_router", "shard_router")


def capture(log, model, target, output):
    commands = []
    for line in log.read_text().splitlines():
        if "Running " not in line or "rustc --crate-name " not in line:
            continue
        start = line.index("rustc --crate-name ")
        command = line[start:].removesuffix(chr(96))
        name = command.split()[2]
        if name not in NAMES:
            continue
        command = command.replace(str(model.resolve()), "$MODEL").replace(str(target.resolve()), "$TARGET")
        assert not re.search(r"(?:^|[= ])/", command)
        commands.append(command)
    assert tuple(x.split()[2] for x in commands) == NAMES
    assert not output.exists()
    output.write_text(json.dumps(commands, indent=2, sort_keys=True)+"\n")


def replay(model, target, out):
    model, target, out = (p.resolve() for p in (model, target, out))
    deps = out/"release/deps"
    deps.mkdir(parents=True)
    # Leave every Cargo target unchanged. Use the other fresh libraries
    # directly, including the two versions of shlex.
    previous = target/"release/deps"
    for p in previous.iterdir():
        if p.suffix in (".rlib", ".rmeta", ".so") and not any(p.name.startswith("lib"+n+"-") for n in NAMES):
            (deps/p.name).symlink_to(p)
    root = model/"research/work-items/RE-009-node115-storage-shard-router-byte-matches"
    commands = json.loads(COMMANDS.read_text())
    assert tuple(x.split()[2] for x in commands) == NAMES
    for line in commands:
        cmd = shlex.split(line)
        assert cmd[:2] == ["rustc", "--crate-name"]
        for i, arg in enumerate(cmd):
            if arg.startswith("native=$TARGET/"):
                native, = (target/"release/build").glob("tikv-jemalloc-sys-*/out/build/lib")
                cmd[i] = "native="+str(native)
            elif i and cmd[i-1] == "--extern":
                name, crate = arg.split("=")
                assert crate.startswith("$TARGET/release/deps/lib"+name+"-")
                candidates = list(deps.glob("lib"+name+"-*.rmeta"))
                if name == "shlex":
                    candidates = [p for p in candidates if "vendor/shlex-1.3.0/" in
                                  (previous/(p.stem[3:]+".d")).read_text()]
                candidate, = candidates
                cmd[i] = name+"="+str(candidate)
            else:
                cmd[i] = arg.replace("$MODEL", str(model)).replace("$TARGET", str(out))
        assert cmd[cmd.index("--out-dir")+1] == str(deps)
        assert not any("$" in s for s in cmd)
        print(cmd[2], *(a for a in cmd if a.startswith(("metadata=", "extra-filename="))), flush=True)
        subprocess.run(["rustc", "+1.95.0", *cmd[1:]], cwd=root, check=True)


if __name__ == "__main__":
    action, *args = sys.argv[1:]
    {"capture": capture, "replay": replay}[action](*map(Path, args))
