#!/usr/bin/env bash
# Mutate Client::connect, its deadline and Stream::connect; the replay test must fail for each one.
# Sources are restored on exit. Run from the repository root; needs an offline cargo setup.
set -u
root=$(git rev-parse --show-toplevel); cd "$root/src/net-utils" || exit 1
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$root/work/target}
tmp=$(mktemp -d)
files=(src/tcp/client.rs src/tcp/deadline.rs)
for f in "${files[@]}"; do cp "$f" "$tmp/$(basename "$f")"; done
restore() { for f in "${files[@]}"; do cp "$tmp/$(basename "$f")" "$f"; done; }
trap 'restore; rm -rf "$tmp"' EXIT
check() { cargo test --offline --all-features --lib connect_matches_the_115_replay 2>&1; }
check | grep '^test result' | sed 's/; finished.*//; s/^/baseline: /'
killed=0 total=0
mutate() {
  local name=$1 file=$2 old=$3 new=$4
  total=$((total + 1))
  OLD=$old NEW=$new python3 - "$file" <<'P' || { echo "$name: pattern not unique"; restore; return; }
import os, sys
p = sys.argv[1]; s = open(p).read()
if s.count(os.environ["OLD"]) != 1: sys.exit(1)
open(p, "w").write(s.replace(os.environ["OLD"], os.environ["NEW"]))
P
  local out; out=$(check)
  if grep -q '^error' <<<"$out" && ! grep -q '^test result: FAILED' <<<"$out"; then echo "$name: does not compile"
  elif grep -q '^test result: FAILED' <<<"$out"; then killed=$((killed + 1)); echo "$name: killed"
  else echo "$name: SURVIVED"; fi
  restore; touch "$file"
}
c=src/tcp/client.rs d=src/tcp/deadline.rs
mutate stream_dropped_before_dial $c '        let address = self.address;
        let stream = deadline::connect(' '        let address = self.address;
        self.stream = None;
        let stream = deadline::connect('
mutate label_debug_description $c '&format!("TcpClient connect {}", self.description)' '&format!("TcpClient connect {:?}", self.description)'
mutate label_names_address $c '&format!("TcpClient connect {}", self.description)' '&format!("TcpClient connect {}", self.address)'
mutate new_stream_not_installed $c '        self.stream = Some(stream);
        Ok(())' '        drop(stream);
        Ok(())'
mutate family_checked_before_dial $c '        let socket = TcpStream::connect(address).await?;
        let IpAddr::V4(ip) = address.ip() else {
            bail!("ip not v4");
        };' '        let IpAddr::V4(ip) = address.ip() else {
            bail!("ip not v4");
        };
        let socket = TcpStream::connect(address).await?;'
mutate mapped_peer_accepted $c 'let IpAddr::V4(ip) = address.ip() else' 'let IpAddr::V4(ip) = address.ip().to_canonical() else'
mutate deadline_text $d 'anyhow!("lu::timeout {label}: {error}")' 'anyhow!("lu::timeout {label}")'
echo "killed $killed/$total"
