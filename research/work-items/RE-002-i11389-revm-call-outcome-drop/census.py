"""RE-002 (11389): drop glue of revm-interpreter 41.0.0 CallOutcome and revm-handler 41.0.0 FrameResult.

The harness builds unmodified revm 41.0.0 types (bytes pinned to 1.11.1) and compares every drop_in_place
instance of CallOutcome, FrameResult, alloy_primitives Log and Vec<Log> it builds with every uncompared
node 115 FDE of the same length (the RE-002-i3929-pair-store-json-seq census): --generate DEPS, --verify,
--verify --rebuild (set CARGO_TARGET_DIR to a directory that may run build scripts).
"""
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "psj_census_for_call_outcome", HERE.parent / "RE-002-i3929-pair-store-json-seq/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = "node115-i11389-calloutcome-"
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ["hl_i11389_revm_outcome"]
census.SEQ = re.compile(r"^_ZN4core3ptr[0-9]+drop_in_place[0-9A-Za-z_$.]*"
                        r"(CallOutcome|FrameResult|log\.\.Log)\$GT\$(\$GT\$)?17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$")
census.role = lambda symbol: re.split(r"17h[0-9a-f]{16}E", symbol)[0]

LABELS = {
    "CallOutcome": ("revm-interpreter", "core::ptr::drop_in_place::<revm_interpreter::interpreter_action::call_outcome::CallOutcome> "
                    "(revm-interpreter 41.0.0; output Bytes, then precompile_call_logs Vec<alloy_primitives::Log>)"),
    "FrameResult": ("revm-handler", "core::ptr::drop_in_place::<revm_handler::frame_data::FrameResult> (revm-handler 41.0.0)"),
}


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    for w, r in zip(delta["windows"], records):
        crate, text = next(v for k, v in LABELS.items() if k in r["source_symbol"])
        w["label"] = "%s (0x%x)" % (text, r["start"])
        w["component"] = "evm"
        w["dependency_identity"] = "vendored-crates:" + crate
        w["source_kind"] = "published-crate rebuild (rustc 1.95.0, revm 41.0.0, bytes 1.11.1)"
    return delta


BASE_DELTA = census.build_delta
verify, generate, sha, Node = census.verify, census.generate, census.sha, census.Node

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--generate", type=Path)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    a = parser.parse_args()
    generate(a.generate) if a.generate else verify(a.rebuild)
