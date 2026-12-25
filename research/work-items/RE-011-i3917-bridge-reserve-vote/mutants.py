#!/usr/bin/env python3
"""Break the bridge votes one rule at a time; the test named for each file must fail each time.

Run from the repository root. The sources are restored afterwards. CARGO_TARGET_DIR is respected.
"""
from pathlib import Path
import subprocess
import sys

NODE = ("src/hl-node", ["--lib", "global_votes_stop_withdrawals"])
EMULATED = ("src/exchange", ["--test", "bridge_reserve_vote_emulated"])
RULES, VOTES, WITHDRAW, LEDGERS, ACTIONS = (Path("src") / name for name in (
    "exchange/src/global_actions.rs", "hl-node/src/global_votes.rs", "hl-node/src/withdraw3.rs",
    "hl-node/src/ledgers.rs", "hl-node/src/block_actions.rs"))
MUTANTS = [
    (RULES, EMULATED, "GlobalVote::fff(VoteFff::B) => *self.reserve = None,", "GlobalVote::fff(VoteFff::B) => {}"),
    (RULES, EMULATED, "Ok((i, a)) if i > a", "Ok((i, a)) if i >= a"),
    (RULES, EMULATED, "Ok((i, a)) if i > a => return Some(Err(reject(0x155))),", ""),
    (RULES, EMULATED, "checked(c.i).and_then(|i| Ok((i, checked(c.a)?)))", "checked(c.a).and_then(|a| Ok((checked(c.i)?, a)))"),
    (RULES, EMULATED, "Ok((i, checked(c.a)?))", "Ok((i, c.a))"),
    (VOTES, NODE, "            bridge.r = reserve.map_or(StateR::B, |(i, a)| StateR::C { i, a });\n", ""),
    (VOTES, NODE, "Self::Reserve(StateR::C { i, a }) => GlobalVote::fff(VoteFff::C(FffC { i: *i, a: *a })),",
     "Self::Reserve(StateR::C { i, a }) => GlobalVote::fff(VoteFff::C(FffC { i: *a, a: *i })),"),
    (VOTES, NODE, "GlobalVote::BB(UpperBb::UpperL(*stop))", "GlobalVote::BB(UpperBb::O(*stop))"),
    (WITHDRAW, NODE, "        latched,\n", ""),
    (WITHDRAW, NODE, "        latch_ignored: bridge.oaw,\n", ""),
    (WITHDRAW, NODE, ".map(|(i, _)| i)", ".map(|(_, a)| a)"),
    (LEDGERS, NODE, "out.freeze.withdrawals_stopped = stopped;", "let _ = stopped;"),
    (ACTIONS, NODE, "(fee, state.freeze.withdrawals_stopped)", "(fee, false)"),
]


def main():
    survived = 0
    for path, (crate, test), old, new in MUTANTS:
        source = path.read_text()
        if source.count(old) != 1:
            sys.exit(f"not unique: {old!r}")
        try:
            path.write_text(source.replace(old, new))
            run = subprocess.run(
                ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j", "4", "--manifest-path",
                 f"{crate}/Cargo.toml", *test], capture_output=True, text=True)
        finally:
            path.write_text(source)
        failed = "test result: FAILED" in run.stdout
        if not failed and "test result: ok" not in run.stdout:
            sys.exit(f"does not compile: {new!r}\n{run.stderr[-2000:]}")
        survived += not failed
        print(("killed   " if failed else "SURVIVED ") + " ".join(f"{old} -> {new}".split()), flush=True)
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} killed")
    sys.exit(bool(survived))


if __name__ == "__main__":
    main()
