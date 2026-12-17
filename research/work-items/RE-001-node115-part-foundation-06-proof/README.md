# RE-001 #3906 · Foundation 06 · liquidity work callback inputs

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The submitted commit identifies the tested revision. The comparison binds the
tested work_record.rs by hash. Independent MIT Rust, static analysis only.

## Evidence

Change types: non-ui

Proof of change: The dependency-free no_std library's project function and
its std input_only_driver.rs and adversarial tests stop at the route decision.
RE-014-liquidity-bucket-115 covers that decision. RE-014-packed-millis-115
covers the earlier conversion. RE-001-node115-foundation-bucket-run leaves
external work opaque. The new work_record in src/node115-liquidity-bucket
models the following bounded portion of that work, with no new dependencies.
The earlier RE-014 manifest pins lib.rs and README.md. An initial in-place
extension failed make verify on the README digest. Both files are restored.
The probe builds work_record.rs standalone and Cargo tests import it by path.
The existing crate API remains unchanged.

| Wrapper | Timed dispatch | Shared work entry | Compared interval up to first CALL | Destination |
|---|---|---|---|---|
| 2d1d600 | 2c7e0b0 | 2d1d880 | [2d1d89e,2d1d97a) | 262ea30 |
| 5185200 | 5617ba0 | 51866a0 | [51866bc,5186798) | 4e197a0 |
| 5185480 | 5617780 | 5185700 | [518571c,51857f8) | 4e197a0 |

Observed in each 220-byte interval, NEG/JNO singles out word zero equal
to 2^63. That path tests word one for presence, skips loading word three
when absent and emits a 0/1 tag. Otherwise the tag is 2. Zero word three
skips the word-two load and gives four identical address fields. For nonzero
word three CMOVAE selects at most one subtraction from word two. SUB and
unsigned JA split the count only when it exceeds the remaining space.
Paired LEAs multiply indices by 40 and add word one modulo 2^64.
Nine qword stores start at RSP+0x208 or +0x238. LEA passes their address
in RDI. The names capacity, base, head, len and the ring interpretation
are inferences. Invalid snapshots exercise machine arithmetic without
asserting reachable layouts or valid addresses.

Test results: 3,000 synthetic snapshots per work entry, all nine words
equal across 9,000 comparisons. Seven Cargo tests passed, including two new
fixtures. All three private byte mutations from CMOVAE to CMOVA changed
the first range and remainder at head equal to capacity. An initial verifier
attempt lacked CMOVA handling and stopped on the mutation. The replay now
interprets both comparisons. No original target bytes changed.

Runtime logs: [offline.txt](offline.txt) contains all twelve direct call
edges, FDEs, one representative disassembly, three interval hashes including
the following call, tool versions and controls. [tests.txt](tests.txt)
contains the Cargo run. From the repository root with the FDE index present

```sh
p=research/work-items/RE-001-node115-part-foundation-06-proof
s=src/node115-liquidity-bucket
python3 "$p/verify.py" >work/06replay && cmp work/06replay "$p/offline.txt"
cargo +1.95.0 test --offline --locked --jobs 2 --manifest-path "$s/Cargo.toml" --target-dir work/06cargo
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier checks indexed FDE starts and ranges against pcrel sdata4
records in .eh_frame and checks internal jump targets and instruction visits.
Its small interpreter follows the flags consumed by these specific paths
and stops before the helper. Only the independently compiled Rust probe runs.
No claim about helper effects, other arguments, later work, whole functions,
compiler byte identity or gates. No registration credit requested.
