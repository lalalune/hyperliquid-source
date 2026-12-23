# RE-001 #18076 | When does a run option remain pending?

Node-runtime and hl-node on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f616749bcbe23a9567b873fa4e773fa2f876be00. Linked ELF VAs.

## Evidence

long-split ends at slot 0x64e1c58. trace.log follows its callee
[0x163a070,0x163a4a8) and the separate value arm of the scanner
[0x1630c90,0x16352c2) to two direct calls into [0x162fc50,0x162fedf).
Assume ordinary run settings, successful intervening helpers and the
constructor's 0x424 flags for the two registered values.

* Null RDX branches at 0x163a0a7. Mask 4 takes 0x163a116 to the
  occurrence path, including slot 0x64e1ba8 at 0x163a239. With R13
  null and mask 0x2000 clear, SETE forces the OR nonzero at 0x163a375.
  The return stores tag 1 and the +0x170/+0x178 internal name.
* Non-null RDX distinguishes an attached empty string even at zero
  RCX. The loop at 0x163a0e0 skips all additional leading '=' bytes.
  Exhaustion supplies a one-past pointer and zero length. Otherwise RDI
  counts skipped bytes, removed from R8 and added to the pointer.
  Mask 4 routes even empty values to the call at 0x163a1fa. Successful
  continuation and mask 2 clear give tag 6 at 0x163a32e.
* Scanner 0x1631c96 reads the result at stack +0x70. Compare tag 1
  at 0x16316a0 on the pending consumption arm. Following length and
  bcmp equality on internal name, 0x1631720 passes the original token
  pointer and length from stack +0x20/+0x18. Both calls use RCX/R8.
  The common helper saves those as R15/R13 before settings checks.

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42,
rustc and Cargo 1.95.0. Static reads and source-only Rust tests.

    p=research/work-items/RE-012-node115-cli-common-settings/i18076-local-run/attached-value
    mkdir -p work/i18076
    python3 -B "$p/trace.py" >work/i18076/trace.log
    cmp "$p/trace.log" work/i18076/trace.log
    (cd "$p" && sha256sum -c manifest.sha256)
    cargo build --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --target-dir work/i18076/build -j 3
    bash "$p/replay.sh" >work/i18076/attached.log
    cmp "$p/attached.log" work/i18076/attached.log

## Implementation and comparison

replay.sh compiles the tests and probe with rustc --edition=2024
against the Cargo debug library. The pending test imports the library's
node_runtime re-export to avoid selecting between cached runtime builds.
Only elapsed test time and blank lines are omitted. No captured execution
or byte masks. An initial direct delivery module build passed. The first
Cargo build straddled a coordinator pull and a link attempt during
dependency recompilation failed with E0463. Rebuild on the stated base
before replay. The additional integration check uses:

    cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test local_run_option_values --test pending_run_values --target-dir work/i18076/build -j 3

## Results and limitations

The original pairs.log on the earlier delivery source showed switch
consumption and last-wins. Main now includes the #18077 behavior.
attached.log records all six current local and pending tests passing.
The separate probe records twelve outcomes across both modes. Rust
keeps '=actions' for both '--replica-cmds-style==actions' and the
separate token '=actions'. Both fail even before a repeat error.
The ordinary attached control succeeds alone and reports repetition
with another valid value. The static helper inputs for the first two
spellings differ, 'actions' versus '=actions'. Seven of twelve attached
suffixes per option change at this boundary. Replacing '=' with plus
in the projection changes those same seven. Mask flips remove the
direct empty or unconditional pending branch. An initial assertion
mistook the store at 0x163a111 for the branch at 0x163a116 and was
corrected against the bytes.

These are conditional projections. The complete state transfer across
scanner iterations, delimiter handling downstream of 0x162fc50 and
final target diagnostics remain open. No local key becomes registered,
no shared CLI edits, byte registration or gate requested. Next trace
the +0xf0 delimiter field through registration to the helper tail jump.
