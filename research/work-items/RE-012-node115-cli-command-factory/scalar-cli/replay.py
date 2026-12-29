"""Compare only locally built CLI error paths against static callback results."""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import node_runtime_cli_validators_115 as elf

img = elf.load()
print(elf.SHA)
bounds = elf.extents(img)
records = json.loads(Path(__file__).resolve().parents[1].joinpath("records.json").read_text(encoding="utf-8"))
assert records["targetSHA256"] == elf.SHA
count = 0
for row in records["validators"]:
    name, command = row["argument"], row["command"]
    if name not in ("wei", "commission-bps", "disable-delegations"):
        continue
    boolean = name == "disable-delegations"
    kind, va, patch = (("bool", 0x56547d0, {0x56547f9: 0x73}) if boolean
                       else ("u64", 0x56544b0, {0x565450c: 0x2c}))
    methods = row["bindings"][0]["methods"]
    assert int(methods[1]["target"], 16) == va
    print(command, name, methods[1]["slot"], hex(va), hex(bounds[va]), img.read(va, 16).hex())
    args = ["--chain=Testnet", command]
    if command == "delegate":
        args += ["--validator=" + "a"*40]
    elif command == "change-validator-profile":
        args += ["--abci-state-fln=fixture"]
    control = b"true" if boolean else b"+1"
    assert elf.call_callback(img, kind, control)[0][0] == "ok"
    assert elf.call_callback(img, kind, control, patches=patch)[0][0] != "ok"
    print("mutation detected", patch)
    cases = ["True", "0", "false ", ""] if boolean else [
        "", "+", "18446744073709551616", "9"*19+"x", "9"*20+"x"]
    for value in cases:
        reason = elf.call_callback(img, kind, value.encode())[0][3]
        for option in [["--"+name+"="+value], ["--"+name, value]]:
            proc = subprocess.run([sys.argv[1], *args, *option], capture_output=True)
            assert proc.returncode == 2 and not proc.stdout
            assert proc.stderr.endswith(b": " + reason + b"\n"), proc.stderr
            print(option, proc.stderr.decode().strip())
            count += 1
assert count == 48
print("matched", count)
