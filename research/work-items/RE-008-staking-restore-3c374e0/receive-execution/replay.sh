set -euo pipefail
s=src/node115-staking
f=research/work-items/RE-008-i3928-register-validator-emulation-115
for flag in '' --release; do
 cargo test --offline --locked --manifest-path "$s/Cargo.toml" $flag --test receive_execution --test execution_jails --test jail_predecessor --test proposer_stakes --test execution_history --test execution_signers --test history_membership --test register_validator_emulation_115 --test fork_captures
done
python3 -Bu "$f/verify.py" --check | diff -u "$f/offline.log" -
echo 'register-validator replay matched offline.log'
