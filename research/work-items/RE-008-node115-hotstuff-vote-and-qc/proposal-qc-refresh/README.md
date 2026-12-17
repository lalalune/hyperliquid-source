# RE-008 #3926 consensus proposal QC refresh and stake eligibility

Linux x86-64 #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 257a94f0ccf58b0679b15fd9b31313920165e06b. Independent MIT Rust.

## Reproduce

From the checkout root with versions recorded in trace.log and after.log

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc
for t in highest-qc-retention timeout-quorum-handoff proposal-qc-refresh; do
  python3 "$p/$t/trace.py" | diff - "$p/$t/trace.log"
done
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make verify catalogue-check
```

## Evidence

Change types: non-ui
Proof of change: before.log records missing API errors on fd5e66ec0ee4d7cf8077ec50fe0b6714735f65c2
with the added timeout_ingress tests. The same sources were present on the
base after syncing. That sync resolved an initial stale README catalogue
check. No shared tables changed here.
Runtime logs: after.log contains offline Rust results and input hashes.
trace.log records FDEs, raw VA instructions, two resolved RELATIVE slots
and 29/29 rejected single-byte mutations.

## Implementation and comparison

0x2e11a27 enters 0x2e13ea0 on successful advance. The absent +838
niche and unsigned +868 <= +750 both bypass 0x2e08750. Otherwise
the TC QC is copied to rsp+90 with its round at +c0 and processed.
Only then are +ae0 and +760 read. The latter is +40 within the
retained QC at +720 (see highest-qc-retention). voting.rs now runs
this prefix, including the possible second advance. wire_codec.rs
shares the subsequent checks with preselected callers. The stateful
path always compares the raw +af0 watermark, including zero.

The 16+4 byte leader comparison precedes the unsigned watermark.
Only survivors query +760 again through 0x64e64b0. Query failure
and missing key have different branches. The tree uses memcmp with
20 bytes and the alternate path calls 0x57f54e0. We model logical
stake keys using the existing StakeMap. Tests separate validator
list and stake keys, change byte 19 and exercise u64 boundaries.

## Results and limitations

Synthetic provider inputs include a deliberately advancing TC QC
to discriminate load order. This does not establish reachability via
admission. MissingFullQc represents incomplete model input. No native
execution, ABI, allocator, log, full helper or compiled byte comparison.
No masks, registration or gate. Next connect the timeout result to
ancestor collection at 0x2e1439e.
