#!/usr/bin/env bash
set -euo pipefail
out=$1
base=research/work-items/RE-002-node115-trading-state-encoders/harness
vendor=src/node-runtime/vendor/serde_core-1.0.229/src/ser/impls.rs
echo "5ee7efc439345e8665da0bd79bc06c02a0506e5fd0f3a4cf11af0c7197eaa643  $vendor" | sha256sum -c -
mkdir -p "$out"
git archive 1a3e8927f730fedbf665a865d68d041d5cdce9a8:"$base" | tar -x -C "$out"
python3 - "$out" "$base" "$vendor" <<'PY'
from pathlib import Path
import re
import sys

out, base, vendor = map(Path, sys.argv[1:])
for manifest in out.rglob("Cargo.toml"):
    origin = base / manifest.relative_to(out).parent
    manifest.write_text(re.sub(
        r'path = "(\.\./\.\./[^"]+)"',
        lambda m: f'path = "{(origin / m[1]).resolve()}"', manifest.read_text()))
source = out / "l/src/lib.rs"
roots = base.parent.parent / "RE-008-staking-disabled-ip/roots.rs"
s = source.read_text()
s = s[:s.index("pub fn run_all()")] + roots.read_text()
s=s.replace('Ip(std::net::Ipv4Addr)','Ip(WireAddr)').replace('    formats::<Ipv4Addr>();','    formats::<WireAddr>();\n    formats::<Ipv4Addr>();')
s=s.replace('#![forbid(unsafe_code)]','#![deny(unsafe_code)]')
v=vendor.read_text()
f=v[v.index('const DEC_DIGITS_LUT'):v.index('#[test]\nfn test_format_u8')].rsplit('#[cfg',1)[0].replace('#[cfg(any(feature = "std", not(no_core_net)))]','')
a=v.index('impl Serialize for net::Ipv4Addr')
w=v[a:v.index('\n}',a)+2].replace('net::Ipv4Addr','WireAddr').replace('self.octets()', 'self.0.octets()')
source.write_text(s+"""
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WireAddr(std::net::Ipv4Addr);
// From vendored serde_core 1.0.229, retaining its original ASCII conversion.
use std::str;
"""+f+'\n#[allow(unsafe_code)]\n'+w+'\n')
with (out / "Cargo.toml").open("a") as f:
    f.write("\n[profile.release.package.trading_state_encoders]\ncodegen-units = 8\n")
PY
RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j2 --manifest-path "$out/Cargo.toml" \
    --offline --locked --release --target x86_64-unknown-linux-gnu
