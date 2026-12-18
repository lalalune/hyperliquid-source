# RE-011 / #3922: Slice C optional receipt clone

Component `evm-rpc`; agent `bx_f8vypmgd_agent-2`. Sole target Linux x86-64
Node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `9b586d10f9`. Changes are confined to this packet and its registry row
plus generated catalogue outputs. Claim: one complete relocation-qualified FDE,
**106 B, 104 raw-equal B, zero non-relocation differences**. Identity stays open.

## Bounded question and established observations

Can the optional receipt adapter at `0x2316480..0x23164ea` be reproduced from
Rust without target-derived operand placement? Yes. Its caller is the
`eth_getTransactionReceipt` future at `0x2a26d40`, with the direct call at
`0x2a279e7`. The existing [receipt selection packet](../RE-011-evm-receipt-selection-115/README.md)
established row selection and gas semantics; this packet adds the previously
missing compiler comparison, not new credit for those observations.
The owned inventory and all active byte-window registry shards were checked:
this complete FDE had no intersecting registered window.

The input is a nullable pointer. Null writes the absent niche
`0x8000000000000000` to output word zero. Present input snapshots the two bytes
at +32 and the qword at +24, calls `0x23217f0` to clone the leading vector, and
copies the assembled 40-byte record to output. Six trailing bytes are padding,
not defined receipt values. `target.asm` preserves the full body; `records.json`
records actual `.eh_frame` extent, caller edge, helper extent and target hashes.
Addresses are ELF virtual addresses. No captured code is executed.

## Independently authored implementation and comparison

`harness/src/lib.rs` expresses `Option<&Receipt>` to `Option<Receipt>` using
`MaybeUninit<Receipt>` for the temporary record. A direct field constructor was
explored first (59 B); temporary full-record construction reproduces the observed
106-byte copy sequence. The opaque 80-byte log represents the observed clone
stride only. Its field meanings, real destructor, and nested allocations are
excluded. The two bytes at +32 are treated as an uninterpreted u16, not validated
receipt discriminants. The cumulative-gas label follows the prior consumer trace.

The production object contains an undefined external Rust-ABI `clone_logs`
declaration with explicit destination and borrowed input pointers. Its single
PLT32 relocation (bytes 30..34) binds one-to-one to `0x23217f0`. The complete
helper body is digest-pinned; its implementation and transitive closure receive
no credit. There are no referenced literals, vtables or jump tables in this
adapter. The helper is deliberately absent from the production library, so this
fragment is not an integrated linkable node. Test builds supply only a clone
observer/model, never included in the compared production object.

The compiler is rustc 1.95.0, opt-level 3, static relocation model, one codegen
unit, overflow checks enabled. Exact flags and tool versions are recorded.
These are fragment reproduction flags, not established whole-node build flags.
Two independent builds must agree in full source bytes and relocation records.
No bytes are patched, placed, transplanted or truncated. No unwind metadata or
whole-ELF equivalence is claimed.

## Reproduction and controls

From the repository root:

```sh
p=research/work-items/RE-011-i3922-slicec-optional-receipt
python3 "$p/verify.py" --rebuild
CARGO_TARGET_DIR="$PWD/work/agent2-slicec/receipt-cargo" cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Python requires pyelftools and Capstone. `--write --rebuild` refreshes generated
packet evidence; default replay checks saved evidence. Scratch remains in work/.
The verifier rejects all 102 non-relocation byte flips, changed helper destination
under the relocation mask, wrong source symbol, missing relocation and truncation
(106 controls). Three compiled variants alter flag width, cumulative value, or
presence behavior; all fail. Rust tests check null without a helper call and 45
present cases spanning empty/nonempty logs and integer boundaries, with exactly
one clone, independent ownership and scalar preservation. They do not execute
the target or validate the real helper.

## Evidence and remaining work

Change types: non-ui. Proof: full-FDE compiler comparison and explicit caller /
helper binding. Offline logs: `offline.log`; repository checks: `validation.log`.
No imported evidence or submodule is modified. No component gate changes.
This narrows the receipt path required by #11361, but does not establish `/evm`
or `/health` behavior on synchronized state. The helper's concrete log types,
complete receipt poll and synchronized-state integration remain open.
Next question: recover the nested log clone's true owned layout and unwind
contract before integrating this adapter with persistent receipts.
