#!/usr/bin/env python3
"""Controls of the Rust comparison: wrong ownership models in src/bincode-fork/tests/drop_glue_115.rs must fail it. The
runner is rust_mutants.py of the gossip-response packet."""
import pathlib
import runpy
import sys

RUNNER = pathlib.Path(__file__).resolve().parents[1] / "RE-005-i3907-gossip-response-decode-emulation/rust_mutants.py"
FILE, TEST = "bincode-fork/tests/drop_glue_115.rs", ("bincode-fork", "drop_glue_115")
MUTANTS = (
    (FILE, "attachment bytes inside the shared cell", TEST, "Arc<Vec<u8>>)>;", "Arc<Box<[u8]>>)>;"),
    (FILE, "value freed before the key", TEST, "\"page\" => freed(page()),", "\"page\" => freed(page().map(|v| v.into_iter().map(|(k, v)| (v, k)).collect::<Vec<Pair>>())),"),
    (FILE, "list freed with its shared cell", TEST, "let got = freed(list);", "let got = freed(Arc::new(list));"),
    (FILE, "held attachments freed", TEST, ".map(|row| row.1.clone()).collect();", ".map(|row| Arc::new(row.1.to_vec())).collect();"),
)

if __name__ == "__main__":
    sys.exit(runpy.run_path(str(RUNNER))["main"](MUTANTS))
