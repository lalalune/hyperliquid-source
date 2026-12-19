#!/bin/sh
# Mutants of the Rust lifecycle model (validator_lifecycle.rs); each must fail
# tests/protected_set_selectors_115.rs (a mutant that does not compile counts as a failure here).
# Run from the repository root. The model file is restored afterwards.
set -u
d=src/node115-staking/src/validator_lifecycle.rs
cp "$d" "$d.orig"
log=${TMPDIR:-/tmp}/protected_set_mutant.$$
trap 'mv "$d.orig" "$d"; rm -f "$log"' EXIT
run() {
    CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target} cargo +1.95.0 test --offline --locked \
        --manifest-path src/node115-staking/Cargo.toml --test protected_set_selectors_115 >"$log" 2>&1
}
fail=0
mutate() {
    cp "$d.orig" "$d"
    sed -i "$2" "$d"
    if cmp -s "$d" "$d.orig"; then echo "$1: pattern not found"; fail=1; return; fi
    if run; then echo "$1: SURVIVED"; fail=1
    elif grep -q "test result: FAILED" "$log"; then echo "$1: killed"
    else echo "$1: did not compile"; fail=1; fi
}
mutate unjail_reads_selector_b 's/                self.private_ip_exempt.iter().any(|key| {/                self.protected_validators.iter().any(|key| {/'
mutate vote_reads_selector_b 's/            .is_some_and(|owner| !self.private_ip_exempt.contains(owner))/            .is_some_and(|owner| !self.protected_validators.contains(owner))/'
mutate unjail_no_exemption 's/                self.private_ip_exempt.iter().any(|key| {/                self.private_ip_exempt.iter().take(0).any(|key| {/'
mutate vote_no_exemption 's/            .is_some_and(|owner| !self.private_ip_exempt.contains(owner))/            .is_some()/'
cp "$d.orig" "$d"
run && echo "unmutated: pass" || { echo "unmutated: FAIL"; fail=1; }
exit $fail
