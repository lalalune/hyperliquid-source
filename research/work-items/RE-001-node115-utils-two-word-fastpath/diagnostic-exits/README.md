# RE-001 #3929 — two startup callers consuming clap diagnostics

Node-runtime / foundation. Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3fb6679e60e3f5a4874e67a3d3c11ff28794cd17, replay
892eb6ee3762f4fdd94ff00530f2a53653cb98d2. MIT analysis and probe.

## Reproduce

Change types: non-ui

Test results: Python 3.12, Capstone 5.0.7, binutils 2.42, Rust/Cargo
1.95.0, cached crates on Linux x86-64. From repository root

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/diagnostic-exits
python3 -B "$q/check.py" >work/diagnostics.log && cmp work/diagnostics.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) contains FDEs, hashes, instruction
bytes, format records, fixture stdout and final JSON. The locked harness
uses help-route's manifest and lock. Only synthetic Rust fixtures ran.
No captured execution. Cargo warnings excluded from stdout.

## Evidence

Proof of change: [safe-entry](../safe-entry/) identified both calls to
App::get_matches_safe. The previous chain and dispatch traces followed
success. Here both error arms independently resolve to the same panic
location. ELF VAs use file deltas 0 for rodata, 4096 for text and 8192
for data.rel.ro.

* At 0x165e275 the unequal arm moves parser output +0..55 to result
  +8..63 and sets the first word to 0x8000000000000001. In 0x2ae41e0
  this selects 0x2ae601b. In 0x2b7b640 the payload survives but the
  tag becomes 16. The 32-bit test at 0x2cde538 selects 0x2ce00c2.
* Track each of 56 byte positions through four straight-line copies.
  The final RAX load in each parent carries payload +48 in AL.
  Both add 241 modulo 256 and branch on unsigned result >= 2.
  The linked _help, _version and unrecognized_subcommand stores at
  0x1638500, 0x1639c40 and 0x1674eab give 15, 16 and 3 respectively.
* Only 15 and 16 fall through to WARN and process::exit(0) at
  0x2ae61b3 or 0x2ce0234. Other kinds select ERROR then panic_fmt
  at 0x2ae62f9 or 0x2ce0391. Both Location records 0x6447db8 and
  0x644e158 resolve to node/src/hl_node.rs line 179 column 21.
  Both formatting adapters forward pointer +8 and length +16
  to Formatter::pad. Each path references stdio _print before the
  optional release. That name uses the prior relocation-masked std
  census only. The exit, panic and pad bodies compare exactly.

## Implementation and comparison

The harness checks clap Error size and kind offset against the copies,
feeds the decoded 256-entry branch table to clap 2.34.0 with the 14
factory names, and checks NodeError::Cli in src/node-runtime/src/error.rs
against the recovered prefix. Flipping either arithmetic immediate in
either caller changes the accepted set. Shifting either path pointer
loses the source match. No new comparison masks or byte registration.

## Results and limitations

17 warning and 16 panic projections across 33 cases. The current
src/hl-node/src/cli.rs parse_args returns 17 errors including help help.
For the 16 ordinary invalid paths src/hl-node/src/main.rs main prints
to stderr and returns 2. RE-012 should review this divergence and the
missing warning wrapper on successful help/version. These are normal
continuations assuming logging returns. Panic handling, eventual process
status on panic, full log bytes, version configuration and root flags
remain open. No gate. Next resolve the common 0x15609d0 log argument
and its source before modeling the entire message.
