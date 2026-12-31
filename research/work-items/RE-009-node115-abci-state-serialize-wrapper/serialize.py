"""Static RE-009 comparison for the state serialize wrapper 0x22ebdc0 of node #115."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import byte_progress
from dispatch import ROOT, Target, compare, extract, mutations, operands, require, sha

START = 0x22ebdc0
CALLER = (0x26a2810,)
PROBE = HERE / "probe"
TOKEN = "AbciStateRef$GT$9serialize17h"
FIELD = (0x458fc8, b"exchange")
CALLS = {0x25e7670: ("node115-w20-rmp-serde-a-25e7670", "13write_map_len"),
         0x25e7940: ("node115-w20-rmp-serde-a-25e7940", "15write_array_len"),
         0x25e8750: ("node115-w20-rmp-serde-a-25e8750", "9write_str"),
         0x2c6bee0: (None, "Exchange$u20$as$u20$serde_core..ser..Serialize$GT$9serialize")}


def build(out):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--bin", "probe", "--locked", "--offline",
                    "--manifest-path", PROBE / "Cargo.toml", "--target-dir", out, "-j4", "--", "-Csave-temps"],
                   cwd=ROOT, check=True)
    dest = out / "objects"
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir()
    hits = [f for f in (out / "release/deps").glob("probe-*.rcgu.o") if TOKEN.encode() in f.read_bytes()]
    for f in hits:
        shutil.copy(f, dest / f.name)
    return dest


def audit(folder, write):
    target = Target()
    print("node #115", sha(target.data))
    _, symbol, body, fields = extract(folder, token=TOKEN, pattern="probe-*.rcgu.o")
    native = target.body(START)
    relocs = [r for r, _ in fields]
    comparison = compare(body, native, relocs)
    print(symbol, len(body), sha(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
    require(len(body) == len(native) == 228 and comparison["relocation_qualified"], "not relocation qualified")
    mutations(target, START, body, native, relocs)
    print("opcode mutation rejected, destination mutation detected")
    decoded = operands(target.disassemble(START, native), START, START + len(native))
    require(set(decoded) == {r["offset"] for r in relocs} and len(relocs) == 5, "relocation offsets")
    windows = {w["id"]: w for w in byte_progress.load_registry(ROOT)["windows"]}
    links = []
    for r, ref in fields:
        inst, va = decoded[r["offset"]]
        row = dict(offset=r["offset"], kind=r["kind"], instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va))
        if va == FIELD[0]:
            require(r["kind"] == 2 and target.read(va, 8) == FIELD[1], row)
            row["bytes"] = FIELD[1].decode()
        else:
            window, token = CALLS[va]
            require(r["kind"] == 4 and inst.mnemonic == "call" and token in ref, row)
            row["native_fde_sha256"] = sha(target.body(va))
            if window:
                require(windows[window]["start"] == va and windows[window]["target_body_sha256"] == sha(target.body(va)), row)
                row["window"] = window
            else:
                row["window"] = None
        links.append(row)
    caller = target.body(CALLER[0])
    calls = operands(target.disassemble(CALLER[0], caller), CALLER[0], CALLER[0] + len(caller))
    sites = sorted(hex(i.address) for i, d in calls.values() if d == START and i.mnemonic == "call")
    require(sites, "caller")
    print("5 relocation destinations bound; called from", sites)
    result = dict(target_sha256=sha(target.data), records=[dict(
        role="state_serialize_wrapper", symbol=symbol, start=START, end=START + len(native),
        target_body_sha256=sha(native), source_offset=0, source_length=len(body), source_body_sha256=sha(body),
        relocations=relocs, links=links, comparison=comparison, caller=hex(CALLER[0]), call_sites=sites)])
    for name, data in (("bodies.bin", body), ("compiled.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())):
        path = HERE / name
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    audit(build(args.out.resolve()), args.write)
