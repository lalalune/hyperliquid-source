#!/usr/bin/env python3
"""Rust-side mutation controls. Each edit of a source file under src/ must fail the named test; the file is restored
afterwards. The page-request and message packets import `main` from here with their own tables."""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
DE = "bincode-fork/src/de.rs"
TEST = ("bincode-fork", "gossip_response_decode_emulation_115")
MUTANTS = (
    (DE, "client rows charged at their Rust size", TEST,
     "decode_elements_with(decoder, 16, |d| {", "decode_elements_with(decoder, core::mem::size_of::<Self>(), |d| {"),
    (DE, "address rows charged 16 bytes", TEST, "decode_elements(decoder, 24).map(Self::Addresses)", "decode_elements(decoder, 16).map(Self::Addresses)"),
    (DE, "address octets charged", TEST,
     "        decoder.reader_mut().read(&mut bytes)?;\n        Ok(Self {\n            fixed", "        decoder.claim_bytes_read(4)?;\n        decoder.reader_mut().read(&mut bytes)?;\n        Ok(Self {\n            fixed"),
    (DE, "address value read as u64", TEST, "value: decoder.read_usize()? as u64,", "value: decoder.read_u64()?,"),
    (DE, "error 4 carries two numbers", TEST, "0 | 2..=4 => Ok(Self::Unit(index)),\n            1 | 5 | 6", "0 | 2..=3 => Ok(Self::Unit(index)),\n            1 | 4..=6"),
    (DE, "status fields read as usize", TEST,
     "            *field = decoder.read_u64()?;\n        }\n        let round = decode_option(", "            *field = decoder.read_usize()? as u64;\n        }\n        let round = decode_option("),
    (DE, "leap second allowed anywhere", TEST, "&& second_of_day % 60 != 59", "&& second_of_day % 60 > 59"),
    ("bincode-fork/src/peers.rs", "first address row wins", TEST, "            std::mem::swap(later, kept);\n", ""),
    (DE, "commit proof names another type", TEST, "client_block::CommitProof>", "client_block::Proof>"),
)


def main(mutants):
    survivors = []
    for path, name, (crate, test), a, b in mutants:
        source = ROOT / "src" / path
        orig = source.read_text()
        assert orig.count(a) == 1, (name, orig.count(a))
        try:
            source.write_text(orig.replace(a, b))
            run = subprocess.run(["cargo", "test", "-j4", "--offline", "--locked", "--test", test], capture_output=True, text=True, cwd=ROOT / "src" / crate,
                                 env={**os.environ, "CARGO_INCREMENTAL": "0", "CARGO_TARGET_DIR": os.environ.get("CARGO_TARGET_DIR", str(ROOT / "work/target"))})
        finally:
            source.write_text(orig)
        out = run.stdout + run.stderr
        if "could not compile" in out:
            raise SystemExit("mutant does not compile: %s\n%s" % (name, out[-3000:]))
        failed = any(line.startswith("test ") and line.endswith("FAILED") for line in out.splitlines())
        print("%s: %s -> %s" % (path, name, "fails " + test if failed else "SURVIVED"), flush=True)
        if not failed:
            survivors.append(name)
    print("killed %d of %d Rust mutants" % (len(mutants) - len(survivors), len(mutants)))
    return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main(MUTANTS))
