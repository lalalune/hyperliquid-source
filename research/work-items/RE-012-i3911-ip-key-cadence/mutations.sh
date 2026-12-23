#!/usr/bin/env bash
# Re-apply each corrected behaviour to src/net-utils/src/ip_semaphore.rs and
# require the #115-grounded tests to fail; the file is restored afterwards.
# Usage (checkout root): bash research/work-items/RE-012-i3911-ip-key-cadence/mutations.sh
set -u
f=src/net-utils/src/ip_semaphore.rs
want=fe5eb83dbd4ce5161480edb641d0fe09813d5747aafcbafcc05ea6d875b8e8ee
[ "$(sha256sum "$f" | cut -d' ' -f1)" = "$want" ] || { echo "unexpected $f digest"; exit 2; }
backup=$(mktemp)
cp "$f" "$backup"
trap 'cp "$backup" "$f"; rm -f "$backup"' EXIT
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target}
run() {
    (cd src/net-utils && cargo test --offline --all-features "$@" 2>&1) | grep -E '^test .* (ok|FAILED)$|^test result' | sort -u
}
mutate() {
    python3 - "$f" "$1" "$2" <<'EOF'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, old
open(path, "w").write(text.replace(old, new))
EOF
}
killed=0
echo "== m1: canonical key in Pool::acquire (c7c32048cb)"
mutate "self.per_ip_semaphore_map.try_acquire(ip);" \
       "self.per_ip_semaphore_map.try_acquire(&ip.to_canonical());"
out=$(run --test ip_key_115 --test ip_registry_promotion); echo "$out"
echo "$out" | grep -q FAILED && killed=$((killed + 1))
cp "$backup" "$f"
echo "== m2: canonical key in IpSemaphore::try_acquire and ip_in_use (92ba9612c0)"
mutate "pub fn try_acquire(&self, ip: IpAddr) -> Result<IpSemaphorePermit, SemaphoreError> {" \
       "pub fn try_acquire(&self, ip: IpAddr) -> Result<IpSemaphorePermit, SemaphoreError> { let ip = ip.to_canonical();"
mutate "pub fn ip_in_use(&self, ip: IpAddr) -> usize {" \
       "pub fn ip_in_use(&self, ip: IpAddr) -> usize { let ip = ip.to_canonical();"
out=$(run --test ip_key_115); echo "$out"
echo "$out" | grep -q FAILED && killed=$((killed + 1))
cp "$backup" "$f"
echo "== m3: re-anchor on a clock step backwards (92ba9612c0)"
mutate "Some(_) => passed(now, self.interval, self.last.unwrap())," \
       "Some(last) => now < last || passed(now, self.interval, last),"
out=$(run --lib cadence_tests); echo "$out"
echo "$out" | grep -q FAILED && killed=$((killed + 1))
cp "$backup" "$f"
echo "== baseline"
out=$(run --test ip_key_115 --test ip_registry_promotion); echo "$out"
out2=$(run --lib cadence_tests); echo "$out2"
if echo "$out$out2" | grep -q FAILED; then echo "baseline FAILED"; exit 1; fi
echo "killed=$killed/3"
[ "$killed" = 3 ]
