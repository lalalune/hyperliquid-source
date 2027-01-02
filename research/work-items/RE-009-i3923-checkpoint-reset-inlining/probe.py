"""RE-009 #3923. Static checkpoint inlining probe. MIT."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ORIGINAL = ROOT / "research/work-items/RE-009-node115-i3923-step2-b"
spec = importlib.util.spec_from_file_location("checkpoint_original", ORIGINAL / "verify.py")
original = importlib.util.module_from_spec(spec)
spec.loader.exec_module(original)

LIMITS = (100, 101, 110, 111, 120)
ROLES = {"worker": "worker..block_in_place..Reset", "exit": "runtime_mt..exit_runtime..Reset"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(body, address):
    insns = list(original.MD.disasm(body, address))
    require(sum(i.size for i in insns) == len(body), "incomplete decode")
    return insns


def observed():
    """Resolve both reset functions through dynamic relocations in the pinned ELF."""
    path = ROOT / "artifacts/node/115/hl-node"
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == original.SHA, "wrong image")
        stream.seek(0)
        elf = ELFFile(stream)
        slots = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                 if r["r_info_type"] == 8}
        offset, = elf.address_offsets(original.VA, original.END - original.VA)
        stream.seek(offset)
        body = stream.read(original.END - original.VA)
    packet = json.loads((ORIGINAL / "records.json").read_text())
    require(sha(body) == packet["target_body_sha256"], "target extent")
    code = decode(body, original.VA)
    calls = [(i.address - original.VA, slots.get(original.reference(i))) for i in code
             if i.mnemonic == "call" and "rip" in i.op_str]
    exit_address = int(packet["got"]["0x64e61d8"], 16)
    sites = {name: [off for off, callee in calls if callee == addr]
             for name, addr in (("exit", exit_address), ("worker", original.RESET))}
    require(sites == {"exit": [0x3cc], "worker": [0x3f5]}, "unexpected reset calls")
    return dict(size=len(body), instructions=len(code), body_sha256=sha(body), calls=sites)


def decisions(stderr):
    result = {name: [] for name in ROLES}
    for line in stderr.splitlines():
        if "into '_ZN7adapter10checkpoint17h" not in line:
            continue
        for name, marker in ROLES.items():
            if marker not in line:
                continue
            match = re.search(r"(not )?inlined into .*\(cost=(\d+), threshold=(\d+)\)", line)
            require(match, "unrecognized inliner remark")
            result[name].append(dict(cost=int(match[2]), threshold=int(match[3]), inlined=not match[1]))
    for rows in result.values():
        rows.sort(key=lambda row: row["threshold"])
    return result


def extract(folder):
    matches = []
    for path in sorted(folder.glob("driver.adapter.*.rcgu.o")):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if not sym.name.startswith("_ZN7adapter10checkpoint17h") or not sym["st_size"]:
                    continue
                text = elf.get_section(sym["st_shndx"])
                raw = text.data()
                require(text.name == ".text." + sym.name and sym["st_value"] == 0
                        and sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] == len(raw), "extent")
                code = decode(raw, 0)
                operands = {i.address + i.disp_offset: i for i in code if i.mnemonic == "call" and "rip" in i.op_str}
                reloc = elf.get_section_by_name(".rela" + text.name)
                require(reloc["sh_info"] == sym["st_shndx"], "relocation owner")
                table = elf.get_section(reloc["sh_link"])
                sites = {name: [] for name in ROLES}
                for field in reloc.iter_relocations():
                    symbol = table.get_symbol(field["r_info_sym"]).name
                    for role, marker in ROLES.items():
                        if marker in symbol:
                            off = field["r_offset"]
                            require(field["r_info_type"] == 9 and field["r_addend"] == -4 and off in operands,
                                    "reset relocation")
                            sites[role].append(operands[off].address)
                matches.append(dict(size=len(raw), instructions=len(code), body_sha256=sha(raw), calls=sites))
    row, = matches
    return row


def rebuild(adapter, limit):
    with tempfile.TemporaryDirectory() as tmp:
        args = ["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu",
                "-Copt-level=3", "-Coverflow-checks=yes", "-Cllvm-args=-threads=1", "-Ccodegen-units=3",
                "-L", f"dependency={adapter}", "-L", f"dependency={adapter}/deps/release/deps",
                "--crate-name", "driver", "-Csave-temps", "-Clto=thin", "-Clinker=true",
                f"-Cllvm-args=-inline-threshold={limit}", "-Cllvm-args=-pass-remarks=inline",
                "-Cllvm-args=-pass-remarks-missed=inline", "--extern", f"adapter={adapter}/libadapter.rlib",
                "--out-dir", tmp, str(ORIGINAL.relative_to(ROOT) / "driver.rs")]
        run = subprocess.run(args, text=True, stderr=subprocess.PIPE)
        if run.returncode:
            raise RuntimeError(run.stderr[-2000:])
        return dict(limit=limit, **extract(Path(tmp)), decisions=decisions(run.stderr))


def validate(doc):
    require(doc["target"] == observed(), "target record changed")
    baseline = (ORIGINAL / "compiler.bin").read_bytes()
    traces = (HERE / "inline.log").read_text().split("limit ")[1:]
    require(len(traces) == len(LIMITS), "missing inliner trace")
    for limit, row in zip(LIMITS, doc["builds"], strict=True):
        require(row["limit"] == limit, "threshold order")
        header, trace = traces[LIMITS.index(limit)].split("\n", 1)
        require(int(header) == limit and decisions(trace) == row["decisions"], "trace differs")
        if limit <= 110:
            variant = 100 if limit == 100 else 101
            raw = (HERE / f"threshold-{variant}.bin").read_bytes()
        else:
            raw = baseline
        require(len(raw) == row["size"] and sha(raw) == row["body_sha256"], "compiler body")
        code = decode(raw, 0)
        require(len(code) == row["instructions"], "instruction count")
        got_calls = {i.address for i in code if i.mnemonic == "call" and "rip" in i.op_str}
        calls = row["calls"]["worker"] + row["calls"]["exit"]
        require(len(set(calls)) == len(calls) and set(calls) <= got_calls, "reset call site")
        for role, cost, limits in (("worker", 100, [limit, limit]), ("exit", 110, [45, limit])):
            expected = [dict(cost=cost, threshold=t, inlined=cost < t) for t in limits]
            require(row["decisions"][role] == expected, "inlining decision")
            require(len(row["calls"][role]) == sum(not r["inlined"] for r in expected), "call count")
        require(row["size"] != doc["target"]["size"], "revisit extent mismatch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", type=Path, help="original packet's first or second adapter directory")
    args = parser.parse_args()
    stored = json.loads((HERE / "results.json").read_text())
    validate(stored)
    if args.rebuild:
        for limit, row in zip(LIMITS, stored["builds"], strict=True):
            require(rebuild(args.rebuild, limit) == row, f"driver differs at {limit}")
    for row in stored["builds"]:
        print(row["limit"], row["size"], row["instructions"], row["calls"])
