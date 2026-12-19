#!/usr/bin/env python3
"""Corruption controls for tests/multistep_trace.rs (RE-008-node115-consensus-multistep-trace).

Each control rewrites one statement of a node115-consensus model file, runs the trace
test and requires a failure; every file is restored afterwards. The baseline run must
pass. Prints a compact log (rust-controls.log is its retained copy).
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "src/node115-consensus/src"
CMD = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
       str(ROOT / "src/node115-consensus/Cargo.toml"), "--test", "multistep_trace"]
CONTROLS = [
    ("R1 local timeout returns early when the flag is already set", "round_progression.rs",
     "    pub fn broadcast_local_timeout(&mut self) {\n        self.timed_out_this_round = true;",
     "    pub fn broadcast_local_timeout(&mut self) {\n        if self.timed_out_this_round {\n"
     "            return;\n        }\n        self.timed_out_this_round = true;"),
    ("R2 a QC advance keeps the previous TC", "round_progression.rs",
     "    state.last_tc = opt_tc;", "    if opt_tc.is_some() {\n        state.last_tc = opt_tc;\n    }"),
    ("R3 advance leaves the timed-out flag set", "round_progression.rs",
     "    state.timed_out_this_round = false;\n", ""),
    ("R4 the FIFO evicts the newest round", "voting/certified.rs",
     "self.order.pop_front()", "self.order.pop_back()"),
    ("R5 the FIFO trims at length == limit", "voting/certified.rs",
     "while self.order.len() as u64 > self.limit", "while self.order.len() as u64 >= self.limit"),
    ("R6 an equal-round QC replaces the highest QC", "voting.rs",
     "qc.round > prev.summary().round", "qc.round >= prev.summary().round"),
    ("R7 a conflicting QC overwrites the certified hash", "voting.rs",
     "                return Some(QcEquivocationAlert {",
     "                self.certified_blocks.insert(qc.round, qc.block_hash);\n"
     "                return Some(QcEquivocationAlert {"),
    # Vote path (trace D).
    ("R8 a vote is not queued", "voting.rs",
     "        round_state.outbound.push(OutboundMessageKind::Vote);\n", ""),
    ("R9 a round equal to the last voted round votes again", "voting.rs",
     "if cur_round <= round_state.last_voted_round ||", "if cur_round < round_state.last_voted_round ||"),
    ("R10 a clock equal to the earliest vote time is refused", "voting.rs",
     "if round_state.clock < round_state.min_vote_time {", "if round_state.clock <= round_state.min_vote_time {"),
    ("R11 the last candidate of the round is taken", "voting.rs",
     "            .find(|b| b.block_round == cur_round && b.block_round > self.committed_round)",
     "            .filter(|b| b.block_round == cur_round && b.block_round > self.committed_round)\n            .last()"),
    ("R12 every QC advance moves the earliest vote time", "round_progression.rs",
     "if !has_tc && state.last_voted_round != cert_round {", "if !has_tc {"),
    ("R13 the timed-out flag does not stop the vote", "voting.rs",
     "        if round_state.timed_out_this_round {\n            return TryVoteOutcome::AlreadyTimedOutInRound;",
     "        if false {\n            return TryVoteOutcome::AlreadyTimedOutInRound;"),
    # Block registration (trace E).
    ("R14 a block in the committed round is stale", "voting/register.rs",
     "if round < self.committed_round {", "if round <= self.committed_round {"),
    ("R15 a duplicate hash is stored again", "voting/register.rs",
     "if self.pending_blocks.contains_key(&block.block_hash) {", "if false {"),
    ("R16 a certified hash does not displace the pending block", "voting/register.rs",
     "if round <= self.committed_round || !certified {", "if true {"),
    ("R17 an uncertified block displaces the pending one", "voting/register.rs",
     "if round <= self.committed_round || !certified {", "if round <= self.committed_round {"),
    ("R18 the committed-round test is dropped from the same-round rule", "voting/register.rs",
     "if round <= self.committed_round || !certified {", "if !certified {"),
    ("R19 a displacement also removes the displaced block's descendants", "voting/register.rs",
     "            self.pending_blocks.remove(&existing);\n",
     "            self.pending_blocks.remove(&existing);\n"
     "            self.pending_blocks.retain(|_, b| b.parent_hash != existing);\n"),
    ("R20 a missing ancestor refuses the block", "voting/register.rs",
     "        self.pending_blocks.insert(block.block_hash, block);\n        RegisterBlockReport {",
     "        if matches!(ancestors, AncestorChainOutcome::MissingBlock(_)) {\n"
     "            return refused(RegisterBlockResult::NotNew);\n        }\n"
     "        self.pending_blocks.insert(block.block_hash, block);\n        RegisterBlockReport {"),
    # Commit (trace F).
    ("R21 the two-chain rule inverted (dropping it is not visible: every QC-justified chain is"
     " consecutive)", "voting/commit_step.rs",
     "if block.block_round != parent.parent_round.saturating_add(2) {",
     "if block.block_round == parent.parent_round.saturating_add(2) {"),
    ("R22 a parent at the committed round commits again", "voting/commit_step.rs",
     "if parent_round <= self.committed_round {", "if parent_round < self.committed_round {"),
    ("R23 pruning also removes the block at the committed round", "voting/commit_step.rs",
     ".retain(|_, block| block.block_round >= committed);", ".retain(|_, block| block.block_round > committed);"),
    ("R24 the walk also commits the block at the committed round", "voting/commit_step.rs",
     "Some(next) if next.block_round <= self.committed_round => break,",
     "Some(next) if next.block_round < self.committed_round => break,"),
    ("R25 committed blocks are queued newest first", "voting/commit_step.rs",
     "        chain.reverse();\n", ""),
    ("R26 a missing ancestor ends the walk instead of aborting the commit", "voting/commit_step.rs",
     "                None => {\n                    return CommitOutcome::MissingAncestor {",
     "                None => break,\n                Some(_) if false => {\n"
     "                    return CommitOutcome::MissingAncestor {"),
    ("R27 the interval histograms keep the first block time", "voting/commit_step.rs",
     "            self.last_committed_block_time = Some(time);\n", ""),
    # TC-justified blocks (trace G).
    ("R28 the two-chain rule removed", "voting/commit_step.rs",
     "        if block.block_round != parent.parent_round.saturating_add(2) {\n"
     "            return CommitOutcome::NotConsecutive;\n        }\n", ""),
    ("R29 a TC block's round is its high QC's round + 1", "voting.rs",
     "            (tc.round, extra_qc.as_ref().unwrap_or(&tc.high_qc))",
     "            (tc.high_qc.f30, extra_qc.as_ref().unwrap_or(&tc.high_qc))"),
    ("R30 a TC block's extra QC is ignored", "voting.rs",
     "            (tc.round, extra_qc.as_ref().unwrap_or(&tc.high_qc))",
     "            (tc.round, extra_qc.as_ref().map(|_| &tc.high_qc).unwrap_or(&tc.high_qc))"),
    # Transactions (trace H).
    ("R32 the (broadcaster, nonce) check removed", "voting.rs",
     "                if let Some(existing) = self.committed_nonces.get(&(meta.broadcaster, meta.nonce)) {",
     "                if let Some(existing) = None::<&[u8; 32]> {"),
    ("R33 the broadcaster check removed", "voting.rs",
     "                if !self.broadcaster_admitted(meta) {", "                if false {"),
    ("R34 a candidate of exactly 5,000,000 size words is refused", "voting.rs",
     "if total_bytes > MAX_BLOCK_TX_BYTES {", "if total_bytes >= MAX_BLOCK_TX_BYTES {"),
    ("R35 committed hashes are not recorded", "voting/commit_step.rs",
     "            if self.excluded_batches.insert(*tx) {\n                self.committed_order.push(*tx);\n            }\n", ""),
    ("R36 the expiry ignores batches that pending blocks carry", "voting/commit_step.rs",
     "                    && !carried.contains(*tx)", ""),
    ("R37 the expiry bound is 60 s", "voting.rs",
     "pub const BATCH_EXPIRY_NANOS: i128 = 20_000_000_000;", "pub const BATCH_EXPIRY_NANOS: i128 = 60_000_000_000;"),
    ("R38 committed hashes are processed oldest block first", "voting/commit_step.rs",
     "chain.iter().flat_map(|link| link.2.iter().copied())", "chain.iter().rev().flat_map(|link| link.2.iter().copied())"),
    ("R39 registration reports no unknown hash", "voting/register.rs",
     "!self.local_tx_sizes.contains_key(*hash) && !self.fallback_tx_sizes.contains_key(*hash)", "false"),
    ("R40 the commit does not look up committed batches", "voting/commit_step.rs",
     "match block.tx_hashes.iter().find(|tx| state.batch_size(tx).is_none()) {",
     "match block.tx_hashes.iter().find(|_| false) {"),
    ("R31 the vote's certificate round is the TC round", "voting.rs",
     "        certificate_round: certificate.f30,", "        certificate_round: parent_round,"),
    # Transaction admission (trace I).
    ("R41 add_tx does not check the first map", "voting/add_tx.rs",
     "if self.local_tx_sizes.contains_key(&tx_hash) {", "if false {"),
    ("R42 add_tx does not check the committed hashes", "voting/add_tx.rs",
     "if self.excluded_batches.contains(&tx_hash) {", "if false {"),
    ("R43 add_tx also refuses a hash in the second map", "voting/add_tx.rs",
     "if self.local_tx_sizes.contains_key(&tx_hash) {",
     "if self.local_tx_sizes.contains_key(&tx_hash) || self.fallback_tx_sizes.contains_key(&tx_hash) {"),
    ("R44 no (broadcaster, nonce) check in add_tx", "voting/add_tx.rs",
     "if let Some(existing) = self.committed_nonces.get(&(meta.broadcaster, meta.nonce)) {",
     "if let Some(existing) = None::<&[u8; 32]> {"),
    ("R45 the broadcaster check has no action fast path", "voting/add_tx.rs",
     "            if config == word {", "            if config == word && false {"),
    ("R46 the batch weight counts actions", "voting/add_tx.rs",
     "sum.saturating_add(action_weight(action))", "sum.saturating_add(1 + 0 * action_weight(action))"),
    ("R47 a list action weighs its length without the floor of 1", "voting/add_tx.rs",
     "2 | 3 | 4 | 14 => action.list_len.max(1),", "2 | 3 | 4 | 14 => action.list_len,"),
    ("R48 the arrival drops the clock's nanoseconds", "voting/add_tx.rs",
     "            arrival: Some(clock),", "            arrival: Some((clock.0, clock.1, 0)),"),
    ("R49 0x2e210f0 keeps every second-map batch", "voting/commit_step.rs",
     "            .filter(|tx| !carried.contains(*tx))\n            .copied()\n            .collect();\n        for tx in &dropped {",
     "            .filter(|_| false)\n            .copied()\n            .collect();\n        for tx in &dropped {"),
    ("R50 0x2e1f9b0 does not run after the committed-hash loop", "voting/commit_step.rs",
     "            report.tx_loop_second_map_dropped = Some(self.retain_carried_second_map());", ""),
]


def run(label):
    env = dict(os.environ, CARGO_TARGET_DIR=os.environ.get("CARGO_TARGET_DIR", str(ROOT / "work/target/multistep")))
    proc = subprocess.run(CMD, cwd=ROOT, capture_output=True, text=True, env=env)
    lines = (proc.stdout + proc.stderr).splitlines()
    keep = [f"== {label}: exit {proc.returncode}"]
    for i, line in enumerate(lines):
        if line.startswith("test ") or line.startswith("test result"):
            keep.append(line)
        elif "panicked at" in line and i + 1 < len(lines):
            keep.append("  " + lines[i + 1].strip())
        elif line.startswith("error[") or line.startswith("error: could not compile"):
            keep.append("  compile " + line)
    return proc.returncode, keep


def main():
    originals = {name: (SRC / name).read_text(encoding="utf-8") for name in {c[1] for c in CONTROLS}}
    log, status = [], 0
    try:
        code, out = run("baseline")
        log += out
        status |= code != 0
        for label, name, old, new in CONTROLS:
            text = originals[name]
            if text.count(old) != 1:
                log.append(f"== {label}: statement not found once")
                status = 1
                continue
            (SRC / name).write_text(text.replace(old, new), encoding="utf-8")
            try:
                code, out = run(label)
            finally:
                (SRC / name).write_text(text, encoding="utf-8")
            log += out
            status |= code == 0 or any(line.startswith("  compile ") for line in out)
    finally:
        for name, text in originals.items():
            (SRC / name).write_text(text, encoding="utf-8")
    print("\n".join(log))
    print("OK" if not status else "FAILED")
    return int(status)


if __name__ == "__main__":
    sys.exit(main())
