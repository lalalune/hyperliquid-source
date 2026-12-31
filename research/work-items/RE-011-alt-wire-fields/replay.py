"""Rebuild 12 byte-key selectors and bind HyperEvm's existing visitors to data."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
M = runpy.run_path(str(HERE.parent / "RE-008-alt-staking-field-placement/replay.py"))
V = M["V"]
check, sha, compare = M["check"], M["sha"], M["compare"]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REPORT = str((HERE / "records.json").relative_to(ROOT))
CODE = str((HERE / "linked.bin").relative_to(ROOT))
CRATE = ROOT / "src/node115-alt-chain-fields"
WIRE = CRATE / "src/lib.rs"
HYPER = HERE.parent / "RE-011-node115-stream-f-logic-byte-matches/lib.rs"

# The name and arity have to appear together in the calling FDE.
PLAN = [
    ("evm_contract", "EvmContract", 2, [0x180ce60, 0x2f91c10, 0x47e4610]),
    ("lt_hash", "LtHash", 3, [0x2f94570]),
    ("lt_hashes", "LtHashes", 3, [0x2f8e520]),
    ("send_to_evm_data", "SendToEvmData", 5, [0x184ac40, 0x2fd1470, 0x48221d0]),
    ("l1_to_evm_erc20_transfer", "L1ToEvmErc20Transfer", 6, [0x184d3d0, 0x2fd3c00, 0x48249d0]),
    ("tx_legacy_wire", "TxLegacyWire", 7, [0x2f877e0, 0x47da620]),
    ("tx_eip2930_wire", "TxEip2930Wire", 8, [0x2f87a80, 0x47da8c0]),
    ("block_body_wire", "BlockBodyWire", 3, [0x2f87980, 0x47da7c0]),
    ("transaction_signed_wire", "TransactionSignedWire", 2, [0x2f91570, 0x47e3f70]),
    ("signed_authorization_wire", "SignedAuthorizationWire", 6, [0x180dd00, 0x2f92ce0, 0x47e5620]),
    ("build_block_context", "BuildBlockContext", 3, [0x1834e90, 0x2fbb210, 0x480d290]),
    ("validator_l1_vote_tracker", "ValidatorL1VoteTracker", 4, [0x1863600, 0x2fea980, 0x4837780]),
]
PREVIOUS = [
    ("hyperevm_visit_str_tag0", [0x299d070, 0x433a560]),
    ("hyperevm_visit_str_tag9", [0x299d2f0, 0x433a7e0, 0x5472d50]),
    ("hyperevm_visit_bytes_tag9", [0x299c930, 0x4339e20, 0x5472610]),
]


def compile_object(source, name):
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as build:
        path = Path(build) / "fields.o"
        subprocess.run(["rustc", "+1.95.0", "--crate-name", name, "--edition=2021",
                        "--crate-type=rlib", "-C", "opt-level=3", "-C", "overflow-checks=yes",
                        "-C", "codegen-units=1", "--emit=obj", "-o", path, source.relative_to(ROOT)],
                       cwd=ROOT, check=True)
        return V["Object"](path.read_bytes())


def caller(target, start, callee, description):
    _, end = target.fde_extent(start)
    check(target.struct_names(start) == [description], "caller description")
    asm = subprocess.check_output(["objdump", "-d", "-Mintel", "--no-show-raw-insn",
                                   f"--start-address={start}", f"--stop-address={end}",
                                   V["TARGET_REL"]], text=True, cwd=ROOT)
    sites = [int(pc, 16) for pc, dest in re.findall(r"^\s*([0-9a-f]+):\s+call\s+([0-9a-f]+)\b",
                                              asm, re.M) if int(dest, 16) == callee]
    check(sites, "no direct call")
    for pc in sites:
        check(target.read(pc, 5) == b"\xe8" + struct.pack("<i", callee-pc-5), "call operand")
    return dict(start=start, end=end, calls=sites, description=description)


def replay(write):
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(version == V["RUSTC_VERSION"], "rustc")
    image = (ROOT / V["TARGET_REL"]).read_bytes()
    check(sha(image) == DIGEST, "wrong target")
    target = V["Target"](image)
    funcs, requests, names = {}, {}, {}
    for path, crate in [(WIRE, "node115_alt_chain_fields"), (HYPER, "stream_f_logic_115")]:
        obj = compile_object(path, crate)
        if write:
            check(obj.data == compile_object(path, crate).data, "object drift")
        if path == WIRE:
            for module, name, arity, starts in PLAN:
                fn = obj.function(module, "select")
                for start in starts:
                    funcs[start] = fn
                    requests[start] = M["operands"](obj, fn)
                    names[start] = (name, arity)
        else:
            for method, starts in PREVIOUS:
                fn = obj.function(crate, method)
                for start in starts:
                    funcs[start] = fn
                    requests[start] = M["operands"](obj, fn)
    plans = M["resolve"](target, requests)
    owners = target.direct_callers(set(names))
    contexts = {owners[s][0] for s in names if names[s][0] == "BuildBlockContext"}
    parents = target.direct_callers(contexts)
    registry = json.loads(M["REGISTRY"].read_bytes()) if write else V["byte_progress"].load_registry(ROOT)
    windows = registry["windows"]
    if not write:  # owners as when this packet was built; later moves are in RE-001 moved-windows.tsv
        windows = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-function-owners/moved.py"))["restore"](windows)
    indices = {r["start"]: i for i, r in enumerate(windows)}
    records, linked, stats = [], bytearray(), Counter()
    for start, fn in sorted(funcs.items()):
        code = fn["body"]
        _, end = target.fde_extent(start)
        check(end == start + len(code), "whole FDE")
        fields = plans.get(start, [])
        check(len(fields) == len(fn["relocations"]), "relocation count")
        body = bytearray(code)
        for f in fields:
            off = f["offset"]
            struct.pack_into("<i", body, off, f["destination"] - start - off - 4)
            stats[f["kind"]] += 1
        native = target.read(start, len(body))
        check(native == body, f"linked mismatch at {start:#x}")
        masks = [dict(offset=f["offset"], kind=2, width=4, addend=-4) for f in fields]
        before = compare(code, native, masks)
        check(before["relocation_qualified"], "unmasked difference")
        for f in fields:
            bad = body.copy()
            pos = f["offset"]
            struct.pack_into("<i", bad, pos, f["destination"] + 8 - start - pos - 4)
            check(not compare(bad, native, [])["relocation_qualified"], "table shift")
        bad = body.copy()
        bad[-1] ^= 1
        check(not compare(bad, native, masks)["relocation_qualified"], "corruption")
        source = dict(path=CODE, encoding="binary", offset=len(linked), body_sha256=sha(body))
        chain = []
        if start in names:
            name, arity = names[start]
            owner, = owners[start]
            chain.append(caller(target, owner, start, f"struct {name} with {arity} elements"))
            if owner in contexts:
                parent, = parents[owner]
                chain.append(caller(target, parent, owner, "struct HyperEvm with 15 elements"))
            component = "staking" if name == "ValidatorL1VoteTracker" else "evm"
            row = dict(id=f"node115-fp-alt-wire-{start:x}", component=component,
                       label=f"{name} raw field selector ({start:#x})", target="node115",
                       start=start, end=end, target_body_sha256=sha(native),
                       source_kind="first-party clean-room rebuild",
                       boundary_basis="Complete #115 FDE, named caller, rustc 1.95.0 select symbol")
            stats[component + "_windows"] += 1
            stats[component + "_bytes"] += len(body)
        else:
            row = windows[indices[start]]
            if row["evidence"] == REPORT:
                row = row["prior_candidate"]
            check(row["component"] == "evm" and row["target_body_sha256"] == sha(native)
                  and row["source"]["body_sha256"] == sha(code) and row["end"] == end, "prior body")
            row = dict(row, prior_candidate=row)
            stats["upgraded"] += 1
            stats["upgraded_bytes"] += len(body)
            stats["gain"] += len(before["raw_difference_offsets"])
        row.update(source=source, evidence=REPORT, relocations=None)
        if write and start not in indices:
            windows.append(row)
        elif write:
            check(windows[indices[start]]["id"] == row["id"], "existing owner")
            windows[indices[start]] = row
        else:
            check(windows[indices[start]] == row, "registry drift")
        records.append(dict(id=row["id"], start=start, end=end, callers=chain,
                            method=fn["symbol"]["name"], fields=fields, source=source,
                            unlinked_sha256=sha(code), differences=before["raw_difference_offsets"]))
        linked.extend(body)
    report = dict(target_sha256=DIGEST, rustc=version, stats=stats, records=records,
                  inputs={str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in (WIRE, HYPER)})
    for path, data in [(REPORT, (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()), (CODE, linked)]:
        if write:
            (ROOT / path).write_bytes(data)
            registry["evidence_sha256"][path] = sha(data)
        else:
            check((ROOT / path).read_bytes() == data and registry["evidence_sha256"][path] == sha(data), path)
    if write:
        M["REGISTRY"].write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    print(HERE.name, DIGEST, version)
    print(json.dumps(stats, sort_keys=True))
    print("All field shifts and body mutations rejected")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    replay(parser.parse_args().write)
