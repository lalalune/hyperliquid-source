#!/usr/bin/env python3
"""Check the recording copy of the vote tracker step (0x54ca6b0) of node #115.

Same source, checks and flags as RE-009-i3923-abci-dec24-vote-step/verify.py; the state layout and the callees differ.
Nothing compiled here, and no captured binary, is ever executed.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("vote_step_timed", HERE.parent / "RE-009-i3923-abci-dec24-vote-step/verify.py")
step = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(step)

# Destinations that differ from the timed copy: symbol pattern, start in #115, text of the registered label.
OWN = {
    r"9vote_step6credit$": (0x54EE690, "bridge deposit credit after a decided deposit vote (recording copy)"),
    r"21spec_from_iter_nested\w+9from_iter": (0x5B8B5A0, None),
    r"7outside5apply$": (0x50D3530, None),
}


def setup():
    step.need(set(OWN) <= {f[0] for f in step.FUNCTIONS}, "unknown role")
    step.PROBE = step.HERE / "probe"
    step.FEATURES = ["--features", "recording"]
    step.HERE, step.REL = HERE, HERE.relative_to(step.ROOT).as_posix()
    step.SHARD = step.ROOT / "research/byte-windows/fp-abci-3923-dec25-vote-step-recording.json"
    step.START = 0x54CA6B0
    step.WINDOW_ID = "node115-abci-3923-dec25-vote-step-recording-%x"
    step.LABEL = ("Vote tracker step, recording copy (0 bridge rounds, 1 validator L1 votes, 2 and 3 hash signature "
                  "trackers): credit or apply what became ready (0x54ca6b0)")
    step.TABLES = [(0x926A44, 4), (0x926A54, 7)]
    step.FUNCTIONS = [(f[0], *OWN.get(f[0], f[1:])) for f in step.FUNCTIONS]
    step.VALIDATORS = b"\x28\x19\x00\x00"


setup()

if __name__ == "__main__":
    step.main()
