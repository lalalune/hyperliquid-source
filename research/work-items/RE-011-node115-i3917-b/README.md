# RE-011 #3917 · Epoch pruning and nested voter storage

Does the unmatched 1,920-byte cleanup at 0x393a980 consume the actual
iterator constructed by Bridge2, and which nested allocations does it release?
Linux x86-64 #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository reference bf0aa906413e5f939677e90712503e713629347f. ELF VAs.

The supplied lalalune #3917 checklist remains valid but partly stale.
The catalogue has 342 bridge windows and three gates. The
[tracker build](../RE-011-i3917-bridge-signature-trackers/) covers
0x368acd0 and 0x368b9d0. The [prune comparison](../RE-010-i3917-bridge-epoch-prune/)
has 1885 versus 1884 bytes and a 223-byte destructor versus 1920.
[Foundation map](../RE-001-node115-foundation-map-wide/) also leaves this
destructor open. The new result is an interpreted comparison across the
caller, destructor and registered iterator step, including nested tree
deallocation order. No new identity window or gate.

## Replay

From the repository root with work/ present, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32 and rustc 1.95.0 (59807616e).

```sh
set -e
p=research/work-items/RE-011-node115-i3917-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" > work/i3917-b.log
diff -u "$p/offline.log" work/i3917-b.log
```

The replay builds with `rustc +1.95.0 -O "$p/model.rs" -o work/i3917-b-model`
and runs only that independent Rust model. Its System allocator wrapper
records Layout sizes during consuming iterator drop. No external crates.
The Python side checks five actual FDEs from .eh_frame, hashes their
complete bytes without masking, decodes with Capstone x86-64 and interprets
only reached instructions in the selected slice. It intercepts the
R_X86_64_RELATIVE destination 0x635de30 at slot 0x64df4a0, records RDI
and RSI, checks EDX zero and poisons volatile registers. No captured code
executes. The log includes direct call bytes and complete size traces.

## Observations

* The selected epoch path calls 0x368a570 at 0x44d8105. Start interpretation
  inside that callee at 0x368a7db with the current row already extracted,
  RBP and R15 equal to 1 << 63, stack +0x28/+0x30/+0x38 holding the tree
  root, height and count. Stop at 0x368aad9 or the UD2 at 0x368a612.
* Status one at stack +0x40 bypasses the second-map check. For status zero
  and a single root row with empty second ring, 0x368aa54 calls 0x3935fe0
  with a null first word and returns immediately. Changing just the second
  length to one reaches UD2 before cleanup. Status one with that same
  synthetic length still drops the row. These are layout probes, not
  assertions that an inhabited second key is possible in production.
* At 0x368aa62..0x368aad4 the caller builds two 32-byte endpoints and
  a count at +64 in stack scratch +0x90. A present root gives each
  endpoint (1,0,root,height). The destructor calls the
  [registered dying_next](../RE-002-node115-wave20-mono-link/) at
  0x393a99b and 0x393a9e8 with RSI pointing to this iterator and RDI
  pointing to a temporary. The step reduces +64 and returns a node and
  index at result offsets 0 and 16. Exhaustion clears the first word.
  A vacated root still costs a 720-byte release while an absent root
  costs none.
* At 0x393aa00 the index scales by 64. The two halves at +0 and +32
  independently select ring or tree. Ring capacities multiply by 104
  and 72 (0x393ac49 and 0x393b06c..0x393b070). Zero capacity skips
  release. For twelve ascending first-map keys the synthetic 6/1/5
  split releases left and right leaves (1160 each), internal node
  (1256), second leaf (808), then outer leaf (720). The interpreter
  checks pointer order independently of the Rust size trace.
* All seven baseline traces agree. Changing the decoded 104 multiplier
  to 96 in memory produces 288 instead of 312 for capacity three.
  The remaining two releases agree, isolating the discrepancy.

## Interpretation and limits

A BTreeMap with zero-size key and two nested map values explains this
ABI. The 32-byte key, unit keys and nine-word values are layout witnesses.
The target first tree's parent pointer at +0x160 is consistent with
eleven 32-byte keys. The test cannot identify their source types.
The interpreter models the flag and operand subset used by these fixtures.
It covers only outer roots of height zero, the empty return of 0x3935fe0,
and normal cleanup including a height-one inner tree. It does not cover
the earlier epoch split, tree lookup via 0x37c6450, unwinding, allocator
internals or the complete vote sequence. Next compare a full compiled
destructor and its exception paths. No byte-equivalence claim.

## Evidence

Change types: non-ui

Test results: offline.log, replay above on the stated base. make doctor
passed. make verify passed imported-source checks then stopped at the
pre-existing tools/elf_index.py packet digest mismatch.
