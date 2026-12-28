"""Compare both public decoders with the selected #115 registration groups."""
from pathlib import Path
import json
import runpy

here = Path(__file__).resolve().parent
proof = runpy.run_path(str(here.parent / "pending-child/check.py"))
args, span, rel, indirect, compare = (proof[k] for k in ("args", "span", "rel", "indirect", "compare"))
commands = json.loads((here.parent / "records.json").read_text(encoding="utf-8"))["commands"]
selected = {"translate-abci-state", "send-signed-action", "check-reachability",
            "compute-referrer-states", "compute-l4-snapshots", "approve-non-expiring-agent"}
assert span(0x16389b1, 0x16389b8)[-1] == 1
indirect(0x1631e47, 0x162cee0)
assert span(0x1631b16, 0x1631b4c)[4] == ord("=")
assert rel(0x1631bcc, b"\x0f\x84") == 0x1631d21
assert rel(0x1631d6c, b"\x0f\x84") == 0x1631ed0
for pc, end in [(0x1650848, 0x16508b2), (0x1651a06, 0x1651a70)]:
    body = span(pc, end)
    assert body[4] == body[22] == 2
    assert rel(end, b"\xe8") == 0x1674f30
for pc in (0x56518c6, 0x5651b78):
    assert int.from_bytes(span(pc, pc+11)[-4:], "little") == 0x404
cases = {}


def case(argv, result):
    cases[argv] = result+"\t"+result


names = {a["argument"] for a in args} | {"max", "staking-withdrawal", "serve-info"}
for i, cmd in enumerate(commands):
    name = cmd["name"]
    if name not in selected:
        continue
    start = int(cmd["allocationCall"], 16)
    end = int(commands[i+1]["allocationCall"], 16) if i+1 < len(commands) else 0x56544a9
    records = [a for a in args if start <= int(a["registration"], 16) < end]
    assert records == [a for a in args if a["command"] == name]
    print(name, hex(start), hex(end), [a["argument"] for a in records])
    values = sorted(a["argument"] for a in records if a["rawFlags"] == "0x425")
    flags = sorted(a["argument"] for a in records if a["rawFlags"] == "0x404")
    assert len(values)+len(flags) == len(records)
    assert all(not int(a["rawFlags"], 16) & 2 for a in records)
    base = "--chain=Local "+name
    opts = ["--"+key+"=v"+str(j) for j, key in enumerate(values)]
    out = ["v"+str(j) for j in range(len(values))]
    full = " ".join([base]+opts)
    case(full, ",".join(out))
    for bad in sorted(names.difference(values, flags)):
        for suffix in ("", "=1"):
            case(full+" --"+bad+suffix, "unknown")
    for j, key in enumerate(values):
        lead = " ".join([base]+opts[:j]+opts[j+1:]+["--"+key])
        case(lead, "missing")
        case(lead+" --bad", "unknown")
        case(lead+"=--bad", ",".join(out[:j]+["--bad"]+out[j+1:]))
        case(full+" --"+key+" other", "repeat")
        for flag in flags:
            case(lead+" --"+flag, "missing")
    for flag in flags:
        for suffix in ("", "=false", "=--bad"):
            case(full+" --"+flag+suffix, ",".join(out+[flag]))
        case(full+" --"+flag+" --"+flag+"=false", "repeat")
    if flags:
        case(full+" --"+" --".join(reversed(flags)), ",".join(out+flags))
for mode in ("run-validator", "run-non-validator"):
    for key in ("replica-cmds-style", "write-user-clearinghouse-states"):
        case("--chain=Local "+mode+" --"+key+" --bad", "unknown")
compare(cases, here)
