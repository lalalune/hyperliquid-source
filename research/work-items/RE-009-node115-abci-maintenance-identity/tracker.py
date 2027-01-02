"""Keep the four vote probes outside the byte registry until an entire FDE qualifies."""
import argparse
from pathlib import Path
import json
import subprocess
from dispatch import HERE, ROOT, SRC, Target, extract, location, operands, require, sha

PAIRS = (("live", 0x27606d0, 0x2760bc0), ("replay", 0x5afa7f0, 0x5afadd0))


def build(out):
    deps = out / "release/deps"
    if not deps.is_dir():
        subprocess.run(["cargo", "+1.95.0", "build", "--lib", "--locked", "--release", "--offline",
                        "--manifest-path", SRC.parent / "Cargo.toml", "--target-dir", out, "-j4"],
                       cwd=ROOT, check=True)
    jemalloc, = sorted(deps.glob("libtikv_jemallocator-*.rlib"))
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
           "-Ccodegen-units=1", "-Clto=off", "-L", f"dependency={deps}"]
    bridge = out / "libtracker_boundary.rlib"
    subprocess.run([*cmd, "--crate-type=rlib", "--crate-name", "bridge", "-Cembed-bitcode=yes",
                    HERE / "tracker_boundary.rs", "-o", bridge], cwd=ROOT, check=True)
    for mode, _, _ in PAIRS:
        for kind in ("l1", "abci"):
            dest = out / (mode + "-" + kind)
            dest.mkdir(exist_ok=True)
            for obj in sorted(dest.glob("boundary.boundary.*.rcgu.o")):
                obj.unlink()
            subprocess.run([*cmd, "--extern", f"bridge={bridge}", "--extern", f"tikv_jemallocator={jemalloc}",
                            "--crate-name", "boundary", HERE / "tracker.rs", "--cfg", mode, "--cfg", kind,
                            "-Csave-temps", "--out-dir", dest, "-Clto=thin", "-Ccodegen-units=3",
                            "-Cllvm-args=-import-instr-limit=160"], cwd=ROOT, check=True)


def pair_delta(t, mode, start, other, blobs, offsets, report):
    left, right = blobs
    require(len(left) == len(right), mode)
    # Only for the sibling comparison. No native bytes enter the compiled
    # artifacts. Every displacement difference is retained separately below.
    skip = {j for off in offsets for j in range(off, off+4)}
    delta = [i for i, (a, b) in enumerate(zip(left, right)) if a != b and i not in skip]
    moves = [i.address - start + i.imm_offset for i in t.disassemble(start, left)
             if i.mnemonic == "mov" and i.op_str == "edi, 0xa"]
    require(len(delta) == 2 and delta == moves and all(right[i] == 11 for i in delta), mode)
    for i in delta:
        report.append(dict(offset=i, l1=hex(start+i), abci=hex(other+i), before=10, after=11))


def audit(out, write):
    t = Target()
    print("node #115", sha(t.data))
    result = dict(target_sha256=sha(t.data), comparisons=[], pairs=[])
    raw = bytearray()
    expected = {
        "live": [(0x2bafce0, 0x2baff80), (0x28aeac0, 0x28b2f10), (0x27605d0, 0x27604d0)],
        "replay": [(0x57c9430, 0x57c96c0), (0x537b870, 0x537aa60), (0x5376540, 0x5376f80)],
    }
    for mode, first, second in PAIRS:
        natives, locals_, refs, relas = [], [], [], []
        for kind, start in (("l1", first), ("abci", second)):
            body = t.body(start)
            insns = t.disassemble(start, body)
            decoded = operands(insns, start, start+len(body))
            require((len(body), len(insns), len(decoded)) ==
                    ((1260, 260, 19) if mode == "live" else (1491, 306, 29)), mode)
            natives.append(body)
            refs.append(decoded)
            _, name, obj, fields = extract(out / (mode + "-" + kind), "6record17h")
            locals_.append(obj)
            relas.append([r["offset"] for r, _ in fields])
            # Reject before normalizing a single byte when extents differ.
            require(len(body) != len(obj), "extent changed, run the full comparison")
            record = dict(mode=mode, kind=kind, start=start, end=start+len(body),
                          native_sha256=sha(body), source_symbol=name,
                          source_sha256=sha(obj), source_offset=len(raw), source_length=len(obj),
                          source_fields=[dict(r, symbol=k) for r, k in fields],
                          status="extent-mismatch", relocation_qualified=False)
            raw.extend(obj)
            result["comparisons"].append(record)
            print(mode, kind, hex(start), len(body), sha(body), "reject", len(obj), sha(obj))
        require(list(refs[0]) == list(refs[1]) and relas[0] == relas[1], mode)
        pair = dict(mode=mode, native_codes=[], source_codes=[], native_operands=[])
        pair_delta(t, mode, first, second, natives, refs[0], pair["native_codes"])
        pair_delta(t, mode, 0, 0, locals_, relas[0], pair["source_codes"])
        changes = []
        for off in refs[0]:
            one, two = refs[0][off], refs[1][off]
            require(one[0].mnemonic == two[0].mnemonic, mode)
            a, b = one[1], two[1]
            if a != b:
                require(one[0].mnemonic == "call", mode)
                changes.append((a, b))
            row = dict(offset=off, l1=hex(a), abci=hex(b), instruction=one[0].mnemonic)
            if a in t.relative:
                row["relative_value"] = hex(t.relative[a])
            site = location(t, a)
            if site:
                row["location"] = site
            pair["native_operands"].append(row)
        require(changes == expected[mode], mode)
        require([r["location"] for r in pair["native_operands"] if "location" in r][:2] ==
                ["hash_signature_tracker.rs:107:28", "hash_signature_tracker.rs:123:32"], mode)
        print(mode, "two report codes differ, three call destinations differ", pair["native_codes"])
        result["pairs"].append(pair)
    for filename, data in (("tracker.bin", raw), ("tracker.json", (json.dumps(result, indent=2)+"\n").encode())):
        path = HERE / filename
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, filename)
        print(filename, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--reuse", action="store_true")
    args = parser.parse_args()
    if not args.reuse:
        build(args.out.resolve())
    audit(args.out.resolve(), args.write)
