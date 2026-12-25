"""Changes src/evm/src/system_transactions.rs in ten places; each change must make the replay fail. Run from the repository
root; the file is restored."""
import os
import subprocess
from pathlib import Path

SRC = Path("src/evm/src/system_transactions.rs")
MUTATIONS = [
    ("balanceOf under the block's fork", "let spec = HyperEvmSpecId::Osaka;", "let spec = HyperEvmSpecId::Cancun;"),
    ("balanceOf with chain ID 999", "chain_id: 1,", "chain_id: 999,"),
    ("balanceOf at the block's time", "timestamp: 1,", "timestamp: self.env.timestamp,"),
    ("balanceOf without the gas limit", "input, OSAKA_TX_GAS_LIMIT_CAP,", "input, ERC20_TRANSFER_GAS,"),
    ("a base fee", "base_fee_wei: 0, ..env }", "..env }"),
    ("the sender's code is never checked", "input, gas, false)?", "input, gas, true)?"),
    ("the sender's code is always checked", "sender_may_have_code, ..self", "sender_may_have_code: false, ..self"),
    ("failed transfers of every token", "&& row.system_address == TOKEN_0_SYSTEM_ADDRESS ", ""),
    ("a top-up of 0", ".filter(|amount| !amount.is_zero())", ""),
    ("80% in the reserve", "U256::from_u64(90)", "U256::from_u64(80)"),
]
env = dict(os.environ, CARGO_TARGET_DIR="work/target", CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0", CARGO_PROFILE_TEST_DEBUG="0")
keep, found = SRC.read_text(), 0
try:
    for name, old, new in MUTATIONS:
        assert keep.count(old) == 1, name
        SRC.write_text(keep.replace(old, new))
        r = subprocess.run(["cargo", "test", "--offline", "--locked", "-j", "4", "--manifest-path", "src/hl-node/Cargo.toml", "--test",
                            "evm_whole_blocks", "system_transactions_match_115"], capture_output=True, text=True, env=env)
        out = r.stdout + r.stderr
        assert r.returncode == 0 or "test result: FAILED" in out, (name, out[-1500:])
        found += r.returncode != 0
        count = next((x for x in out.splitlines() if x.endswith(" failures")), "")
        print("%s: %s %s" % (name, "detected," if r.returncode else "NOT DETECTED", count), flush=True)
finally:
    SRC.write_text(keep)
print("%d of %d" % (found, len(MUTATIONS)))
