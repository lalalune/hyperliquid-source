#!/usr/bin/env python3
"""Rust-side mutation controls for the heartbeat rows: each wrong model must fail
heartbeat_decode_emulation_115. The edited sources are restored afterwards."""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
HB = ROOT / "src/bincode-fork/src/de/heartbeat.rs"
DE = ROOT / "src/bincode-fork/src/de.rs"
SEPARATE = """        let prefix = Prefix {
            stakes: decode_option(d, STAKES)?,
            validators: decode_option(d, SET)?,
        };
        let trailing = Decode::decode(d)?;
        let Prefix { stakes, validators } = prefix;
        Ok(Self {
            stakes,
            validators,
            trailing,
        })"""
MUTS = {
    "snapshot fields decoded one by one (the set is freed before the stakes)": [
        (HB, SEPARATE, """        Ok(Self {
            stakes: decode_option(d, STAKES)?,
            validators: decode_option(d, SET)?,
            trailing: Decode::decode(d)?,
        })""")],
    "prefix holds the set before the stakes (dropped in that order)": [
        (HB, """struct Prefix {
    stakes: Option<ValidatorStakes>,
    validators: Option<BTreeSet<Validator>>,
}""", """struct Prefix {
    validators: Option<BTreeSet<Validator>>,
    stakes: Option<ValidatorStakes>,
}""")],
    "set option decoded before the stakes option": [
        (HB, """            stakes: decode_option(d, STAKES)?,
            validators: decode_option(d, SET)?,
        };""", """            validators: decode_option(d, SET)?,
            stakes: decode_option(d, STAKES)?,
        };""")],
    "validator stakes: set before map": [
        (HB, """            values: Decode::decode(d)?,
            validators: Decode::decode(d)?,""", """            validators: Decode::decode(d)?,
            values: Decode::decode(d)?,""")],
    "set: no per-key unclaim": [(DE, """            decoder.unclaim_bytes_read(elem_size);
            set.insert(T::decode(decoder)?);""", """            set.insert(T::decode(decoder)?);""")],
    "set: keys collected into a vector, then inserted": [
        (DE, """            set.insert(T::decode(decoder)?);
        }
        Ok(set)""", """            buf.push(T::decode(decoder)?);
        }
        set.extend(buf);
        Ok(set)"""),
        (DE, """        let mut set = BTreeSet::new();
        for _ in 0..len {""", """        let mut set = BTreeSet::new();
        let mut buf = Vec::new();
        for _ in 0..len {""")],
    "stakes option diagnostic names another type": [
        (HB, '"core::option::Option<node::consensus::validator_stakes::ValidatorStakes>"',
         '"core::option::Option<node::consensus::validator_stakes::Stakes>"')],
}
originals = {HB: HB.read_text(), DE: DE.read_text()}
survivors = []
try:
    for name, edits in MUTS.items():
        texts = dict(originals)
        for path, a, b in edits:
            assert texts[path].count(a) == 1, (name, a)
            texts[path] = texts[path].replace(a, b)
        for path, text in texts.items():
            path.write_text(text)
        r = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--test", "heartbeat_decode_emulation_115"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                           cwd=ROOT / "src/bincode-fork", env={**os.environ, "CARGO_TARGET_DIR": str(ROOT / "work/target")})
        r.stdout = "\n".join([line for line in r.stdout.splitlines()
                              if line.startswith("test result") or "panicked at" in line or line.startswith("error") or line.startswith("  left") or line.startswith(" right")][:4])
        if r.stdout: r.stdout += "\n"
        print(name, "->", r.stdout.strip().replace("\n", " | ")[:300])
        if "FAILED" not in r.stdout and "error" not in r.stdout:
            survivors.append(name)
finally:
    for path, text in originals.items():
        path.write_text(text)
print("killed %d of %d Rust mutants" % (len(MUTS) - len(survivors), len(MUTS)))
sys.exit(1 if survivors else 0)
