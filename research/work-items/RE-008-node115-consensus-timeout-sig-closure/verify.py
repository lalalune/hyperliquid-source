"""Static node 115 check of the consensus timeout signature closure (0x5942cc0). Only cargo/rustc are run."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "staking_batch1", HERE.parent / "RE-008-node115-staking-identity-batch-1/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require, digest = base.require, base.digest
START, END = 0x5942CC0, 0x5942DB9
CALLERS = (0x564C1A0, 0x564C520)
GOT = {"_rjem_malloc": 0x6355830, "verify_consensus_sig": 0x57E8BD0, "_rjem_sdallocx": 0x635DE30,
       "handle_alloc_error": 0x141E251}
PLT = {"_Unwind_Resume": 0x63F0A50}


def build(src_dir):
    """cargo build of the harness; returns (body, relocations) of the one 249-byte closure."""
    with tempfile.TemporaryDirectory() as td:
        work = Path(td) / "h"
        shutil.copytree(src_dir, work)
        env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps",
                   CARGO_TARGET_DIR=str(Path(td) / "target"))
        run = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
                             cwd=work, env=env, capture_output=True, text=True)
        require(run.returncode != 0 and "undefined symbol: _rjem_malloc" in run.stderr,
                "link must fail only for the absent allocator/verifier")
        hits = []
        for obj in sorted((Path(td) / "target/release/deps").glob("tcb-*.rcgu.o")):
            with obj.open("rb") as stream:
                elf = ELFFile(stream)
                symtab = elf.get_section_by_name(".symtab")
                for sym in symtab.iter_symbols():
                    if sym["st_info"]["type"] != "STT_FUNC" or "call_mut" not in sym.name:
                        continue
                    sec = elf.get_section(sym["st_shndx"])
                    body = sec.data()[sym["st_value"]:sym["st_value"] + sym["st_size"]]
                    rels = []
                    for rela in elf.iter_sections():
                        if rela["sh_type"] == "SHT_RELA" and rela["sh_info"] == sym["st_shndx"]:
                            for r in rela.iter_relocations():
                                if sym["st_value"] <= r["r_offset"] < sym["st_value"] + sym["st_size"]:
                                    rels.append((r["r_offset"] - sym["st_value"], r["r_info_type"], r["r_addend"],
                                                 symtab.get_symbol(r["r_info_sym"]).name))
                    if any("verify_consensus_sig" in x[3] for x in rels):
                        hits.append((bytes(body), sorted(rels)))
    require(len(hits) == 1, "unique closure")
    return hits[0]


def destination(node, target, at, kind):
    disp = START + at + 4 + struct.unpack_from("<i", target, at)[0]
    if kind == 4:
        return disp
    try:
        return node.relative(disp)
    except StopIteration:
        raise ValueError("no RELATIVE slot at " + hex(disp)) from None


def compare(node, body, target, rels):
    require(len(body) == len(target) == END - START, "extent")
    masks, bindings = [], []
    for at, kind, addend, sym in rels:
        require(addend == -4 and body[at:at + 4] == bytes(4), "unplaced field")
        want = [a for k, a in (GOT if kind != 4 else PLT).items() if k in sym]
        require(len(want) == 1, "known callee " + sym)
        got = destination(node, target, at, kind)
        require(got == want[0], "destination " + sym)
        masks.append(dict(offset=at, kind=kind, width=4, addend=-4))
        bindings.append(dict(offset=at, symbol=sym, destination=hex(got)))
    require(len(rels) == 6, "relocation count")
    result = base.compare(body, target, masks)
    require(result["relocation_qualified"], "non-relocation difference")
    return dict(name="consensus timeout signature closure", start=START, end=END,
                source_body_sha256=digest(body), target_body_sha256=digest(target),
                bindings=bindings, relocations=masks, comparison=result)


def check_node(node):
    expected = {START: END - START}
    require(node.fdes(expected) == expected, "closure FDE")
    for at in CALLERS:
        call = node.read(at, 5)
        require(call[0] == 0xE8 and at + 5 + struct.unpack_from("<i", call, 1)[0] == START, "caller")
    return {hex(START): digest(node.read(START, END - START))}


def verify(rebuild, write=False):
    node = base.Node()
    witnesses = check_node(node)
    print(HERE.name, "Linux x86-64 node 115", base.TARGET)
    binary, records = HERE / "body.bin", HERE / "records.json"
    source = (HERE / "harness/src/main.rs").read_bytes()
    if rebuild:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        print("cargo +1.95.0 build --release --offline --locked  (CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps)")
        body, rels = build(HERE / "harness")
    else:
        body = binary.read_bytes()
        rels = [tuple(r) for r in json.loads(records.read_text())["object_relocations"]]
    target = node.read(START, END - START)
    row = compare(node, body, target, rels)
    report = dict(target_sha256=base.TARGET, source_sha256=digest(source),
                  cargo_toml_sha256=digest((HERE / "harness/Cargo.toml").read_bytes()),
                  fde_sha256=witnesses, object_relocations=[list(r) for r in rels], record=row)
    print(json.dumps(row, sort_keys=True))
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(base.rejected(lambda: compare(node, body, bytes(bad), rels)), f"mutation {i}")
    print("Rejected all", len(target), "single-byte target mutations, including every destination")
    if rebuild:
        text = source.decode()
        controls = [
            ("        let round = *round;\n        let body = TimeoutPayload::new(ctx_pair, tc, round, signer);\n",
             "        let body = TimeoutPayload { ctx_pair: *ctx_pair, tc_round: tc.round, row_round: *round, addr: *signer };\n"),
            ("        let body = TimeoutPayload::new(ctx_pair, tc, round, signer);\n        let payload = SigningPayload::Timeout(Box::new(body));\n",
             "        let payload = SigningPayload::Timeout(Box::new(TimeoutPayload::new(ctx_pair, tc, round, signer)));\n"),
            ("InvalidTcSig = 9", "InvalidTcSig = 8"),
        ]
        for old, new in controls:
            require(text.count(old) == 1, old)
            with tempfile.TemporaryDirectory() as td:
                alt = Path(td) / "h"
                shutil.copytree(HERE / "harness", alt)
                (alt / "src/main.rs").write_text(text.replace(old, new))
                cb, cr = build(alt)
            ok = base.rejected(lambda: compare(node, cb, target, cr))
            print("Rejected" if ok else "ACCEPTED", "control:", new.strip()[:70], len(cb), digest(cb))
            require(ok, old)
    if write:
        binary.write_bytes(body)
        records.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    require(binary.read_bytes() == body and json.loads(records.read_text()) == report, "saved evidence")
    print("OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    verify(args.rebuild or args.write, args.write)
