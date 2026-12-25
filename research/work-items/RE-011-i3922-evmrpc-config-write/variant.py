#!/usr/bin/env python3
"""Rewrite harness/evm_rpc/src/lib.rs into a control variant (offline.log restores the file afterwards).

variant.py plain-f64     the two time limits become plain f64 fields (no Duration newtype)
variant.py same-module   Duration is defined inside expensive_call_limiter, next to EvmRpcConfig
"""
import sys
from pathlib import Path

LIB = Path(__file__).resolve().parent / "harness/evm_rpc/src/lib.rs"


def main(kind):
    s = LIB.read_text()
    a, b = s.index("pub mod duration"), s.index("pub mod expensive_call_limiter")
    if kind == "plain-f64":
        s = s.replace("_limit: Duration,", "_limit: f64,").replace("Duration(0.15)", "0.15").replace("Duration(5.0)", "5.0")
        s = s.replace("    pub use crate::duration::Duration;\n", "")
        s = s[:a] + s[b:]
    elif kind == "same-module":
        body = s[a:b]
        body = body[body.index("\n") + 1:body.rindex("}")].replace("    use serde::{Deserialize, Serialize};\n", "")
        s = s[:a] + s[b:]
        s = s.replace("    pub use crate::duration::Duration;\n", body, 1)
    else:
        raise SystemExit(__doc__)
    LIB.write_text(s)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "")
