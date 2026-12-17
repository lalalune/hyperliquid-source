# RE-009 #3923 ABCI support at selection time

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e999513030659281676ea1e3abb07c1d63403410. Static ELF virtual addresses.

## Evidence

Change types: non-ui
Test results: From repository root run
`bash research/work-items/RE-017-node115-digest-vote-admission/selection-snapshot/check.sh`.
Locked offline debug and release suites passed with Clippy and 12 rejected
instruction mutations. Existing flat-voter-search/verify.py also reproduced
509 and 455 placed bytes. No new window or full gate requested.
Runtime logs: offline.log contains versions, readelf FDE checks, focused
Capstone bytes, controls and test results with checkout prefix removed.
Proof of change: the read-only query and individual map writes previously
could not return the support payloads present when selection occurred.
tracker.rs now uses a shared admission decision over the actual support
maps and returns a separate image. The existing digest-support-gate crate
is a test-only dependency for both calls to 0x28a9db0. Its weighted and
count paths are exercised with one eligible key each. Cargo.lock includes
its existing staking comparison dependency.

## Observations and inference

Within 0x28b2f10..0x28b46f9 the input R9 is saved at +0x150 and passed
to both inserts. Their result destination is stack+0xa0. Both paths join
at 0x28b4162 testing preserved BPL, set by 0x28b40ca or forced true
at 0x28b4115. No result tag or displaced bytes enter the gate. Only
a false prior result allows the second call, whose success stores the
selector and digest at height offsets 32 and 33. The parent packet
establishes family order and the capacity bypass on a candidate hit.

0x28b41e2/41f7 and 0x28b429f/42b5 dispatch independently for each
map. Tree routines recursively allocate and flat routines allocate with
104/96 byte row sizes. The two resulting headers and digest occupy
stack+0x310/330/350 before 0x28b44b3 resumes iteration. 0x28b45fd
through 0x28b4649 returns those 96 bytes. This supports logical owned
copies. The new test distinguishes selection after key one from selection
after key two, checks a later replacement in both maps, and establishes
that a first admission allows a second at 2200 prior incidences. Controls
include rejection without creation and skipping both checks after selection.

The adapter assumes valid containers, logical empty defaults, resolved
eligibility and successful cloning. Exact tree shape, padding, native
clone internals, allocation errors, cryptographic checks and unwind
paths remain open. No captured execution, whole caller comparison or
normalization. Next resolve the post-loop height inspection at 0x28b44b8.
