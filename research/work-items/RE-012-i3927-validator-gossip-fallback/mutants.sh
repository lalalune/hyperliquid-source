#!/bin/bash
# Rust mutation controls for RE-012-i3927-validator-gossip-fallback. Each mutant must fail the tests.
set -u
export CARGO_TARGET_DIR=work/target
S=src/node-runtime/src/gossip_config/startup.rs
G=src/node-runtime/src/gossip_config.rs
cp $S work/i3927-startup.rs.orig; cp $G work/i3927-gossip_config.rs.orig
run() {
  name=$1; file=$2; from=$3; to=$4
  python3 - "$file" "$from" "$to" <<'PY'
import sys
p,a,b=sys.argv[1:]; s=open(p).read(); assert s.count(a)==1, a; open(p,'w').write(s.replace(a,b))
PY
  out=$(cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test gossip_validator_fallback 2>&1 | grep -E '^test result|^error' | head -2)
  echo "mutant $name: $out"
  cp work/i3927-startup.rs.orig $S; cp work/i3927-gossip_config.rs.orig $G
}
run epoch-stamp-max $G 'file_mtime_stamp(0, 0).expect("the epoch is representable")' 'file_mtime_stamp(i64::from(u32::MAX), 0).expect("the epoch is representable")'
run assertions-absorbed $S 'Err(err @ NodeError::Config(_)) => return Err(err),' 'Err(NodeError::Config(_)) if false => unreachable!(),'
run no-second-load $G '        if path.is_file() {
            let loaded' '        if false {
            let loaded'
run warning-text $S '"using default gossip config: {err}"' '"using default config: {err}"'
run discovery-off $G '            try_new_peers: true,
            chain,
            reserved_peer_ips: BTreeSet::new(),' '            try_new_peers: chain != chain,
            chain,
            reserved_peer_ips: BTreeSet::new(),'
echo "restored: $(git diff --stat -- $S $G | tail -1)"
