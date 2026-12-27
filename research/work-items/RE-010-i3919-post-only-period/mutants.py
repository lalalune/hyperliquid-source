"""Change one place of the Rust sources at a time. The tests of the period have to fail each time.

  python3 -B mutants.py    # CARGO_TARGET_DIR and the build variables as for the tests

The sources are written back at the end, also after an error.
"""
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TESTS = ["post_only", "only_the_canonical_bytes_decode"]
EDITS = [
    ("src/hl-node/src/block_actions.rs", "ledgers.perps.prices.renew_post_only(self.chain as u8, precise, height);", "",
     "blocks do not set the end"),
    ("src/hl-node/src/block_actions.rs", "            venue.opening = opening;\n", "", "orders and withdrawals do not ask"),
    ("src/hl-node/src/block_actions.rs", "PROTECTED_VAULT_SET_A.contains(&signer) || ", "", "one list of addresses is left out"),
    ("src/hl-node/src/withdraw3.rs", "        open_height: opening.from_height,\n", "", "withdrawals do not read the height"),
    ("src/hl-node/src/modify.rs", "venue.opening.apply(ledger.order_context(user, time_ms)?)", "ledger.order_context(user, time_ms)?",
     "modifications do not ask"),
    ("src/hl-node/src/perp_ledger.rs", "hlp_cancel.or(self.prices.last_hlp_cancel)", "self.prices.last_hlp_cancel",
     "the time of the cancel is lost"),
    ("src/hl-node/src/ledgers.rs", "            sections.push(hlp_cancel);\n", "", "the time is not stored"),
    ("src/hl-node/src/block_actions.rs", "refresh_is_due(block_time, argument, opening)", "refresh_is_due(block_time, block_time, opening)",
     "the age of an update comes from the clock"),
    ("src/hl-node/src/global_prices.rs", "Opening { not_before, from_height, height, initial_height }",
     "Opening { not_before, from_height: if at == [0; 3] { 0 } else { from_height }, height, initial_height }",
     "without a time the height is not asked"),
    ("src/exchange/src/post_only.rs", "now > last_hlp_cancel", "now >= last_hlp_cancel", "30 seconds exactly are enough"),
]


def run():
    command = ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j6", "--manifest-path", "src/hl-node/Cargo.toml", "--lib", "--"]
    done = subprocess.run(command + TESTS, cwd=ROOT, capture_output=True, text=True)
    result = re.search(r"test result: \w+\. (\d+) passed; (\d+) failed", done.stdout)
    if not result:
        raise SystemExit("no test ran:\n" + done.stderr[-2000:])
    return int(result[1]), int(result[2])


def main():
    print("unchanged: %d passed, %d failed" % (first := run()))
    if first[1]:
        raise SystemExit("the tests fail without a change")
    for name, old, new, what in EDITS:
        path = ROOT / name
        text = path.read_text()
        if text.count(old) != 1:
            raise SystemExit(f"{name}: {old!r} is there {text.count(old)} times")
        try:
            path.write_text(text.replace(old, new))
            passed, failed = run()
        finally:
            path.write_text(text)
        print(f"{what}: {passed} passed, {failed} failed")
        if not failed:
            raise SystemExit("a change is not detected")


main()
