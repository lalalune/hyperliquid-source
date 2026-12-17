# RE-012 | Does the large TCP traffic sort use the same order as the small one?

The poll offsets in this packet refer to the [earlier writer](../RE-012-node115-report-timestamps/logs-before.txt).
For the current writer and a replay of these inputs in an isolated copy,
see the [timestamp comparison](../RE-012-node115-report-timestamps/README.md#reproduction).

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Static analysis of the
traffic task in [report-timers](../RE-012-node115-report-timers/README.md)
continues the small-sort observation in
[stream-polls](../RE-012-node115-tcp-stream-polls/README.md).

## Observations

The poll at slot three of vtable `0x6497428` releases the registry lock
at `0x4781cb7`. It skips sorting below two entries (`0x4781cdf`).
The split at `0x4781ddb` uses insertion with sorted prefix length one for
2–20 rows. From 21 rows the indirect call at `0x4781dfa` uses slot
`0x64eb178`. Both paths rejoin at `0x4781ce9` before writing at
`0x4781d12`. The larger path uses a 65-row threshold for the flag passed
to drift sort and a 257-row threshold for allocating scratch space.

At `0x4768fd8..0x4768ff9`, the strict unsigned comparison shifts a
16-byte row only when the incoming key is smaller. With S = 2^63
and b the rate's unsigned bit pattern, a negative rate retains b and a
positive rate uses b XOR (S − 1). This includes both signs of zero.
The same sign-bit pair at `0x4559c0` feeds the large sort, including
the four- and eight-row helpers. The quicksort recursion uses slot
`0x64eb180`. Its two range checks point to the compiler's
`core/src/slice/sort/stable/quicksort.rs` at 77:31 and 71:23.

## Reconstruction and comparison

The [private key](../../../src/net-utils/src/tcp/asynchronous/reporting.rs)
takes the negated rate. For a sign-clear word it sets the high bit,
otherwise it complements the word. Negation flips S, so this yields the
same rank for every bit pattern as the [earlier code](reporting-before.txt).
This is an inference about representation. The node's original type and
names remain unknown. The prior insertion body was 200 bytes versus 265.
The new shape gives the following complete FDE and STT_FUNC comparisons.

| Target | Rebuilt symbol | Bytes | Raw equal | Equal outside relocations |
| --- | --- | ---: | ---: | ---: |
| 0x4768f00 | insertion_sort_shift_left | 265 | 261 | 261/261 |
| 0x476c990 | driftsort_main | 276 | 245 | 244/244 |
| 0x4787550 | drift::sort | 2014 | 1962 | 1962/1962 |
| 0x476ccf0 | stable quicksort | 2358 | 2291 | 2290/2290 |
| 0x47678b0 | median3_rec | 287 | 271 | 271/271 |
| 0x4769010 | small_sort_general_with_scratch | 1191 | 1151 | 1151/1151 |
| 0x4768060 | sort4_stable | 456 | 452 | 452/452 |
| 0x47689b0 | sort8_stable | 998 | 982 | 982/982 |

[Replay](proof.py) follows the rebuilt poll's two actual calls.
[Records](records.json) retain raw target bytes, offsets into the decoded
[object bytes](rebuilt.hex), differences and references. Only the four
bytes of each PC32, PLT32 or GOTPCREL field are masked. Each displacement
is checked against its destination. Checks include the recursive object
symbols, relative slots, memcpy import, unwind PLT, literals and panic
locations. All 7,613 unmasked byte changes and all 58 displacement changes
are rejected by their respective checks. Allocator and external panic
bodies are outside this comparison.

The 276-byte entry is already counted under `node115-coll-w12-476c990`.
Seven additional Rust core bodies qualify for 7,569 bytes, with 7,369
unmasked bytes. The insertion result replaces the extent mismatch in the
census. The prior [stream records](../RE-012-node115-tcp-stream-polls/records.json)
remain available. The first-party task still differs in extent (1673 vs
486). No full-module denominator or identity credit follows.

## Replay blocker

The older stream check stopped at `address outside every FDE: 0x4559c0`
once insertion reached equal length. The verifier had no size for that
constant and only accepted prior negative insertion builds. The
[stream replay](../RE-012-node115-tcp-stream-polls/verify.py) now checks
the 16-byte literal and reconstructs the additional expected build from
the new insertion record and exact bytes. All other rows retain their
prior comparisons. Both build directories gave the same output. The
stream, listener and timer manifests pin the changed verifier.

## Reproduction

Use the pinned ELF, cached crates, Linux x86-64, Rust 1.95.0 with
LLVM 22.1.2, Python 3.14.10 and GNU objdump 2.47 with Intel syntax
and exact FDE ranges. The existing timer driver enables the reporting
tasks with Tokio 1.53.1, ThinLTO, overflow checks and 48 net-utils units.

```bash
set -eu
prefix=research/work-items/RE-012-node115
p=$prefix-traffic-sort
for run in a b; do
  (
    export RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="work/traffic-order-$run"
    cargo +1.95.0 build --release --offline --locked --manifest-path "$prefix-report-timers/Cargo.toml"
    python3 -B "$p/proof.py" "$CARGO_TARGET_DIR"
    python3 -B "$prefix-report-timers/proof.py" "$CARGO_TARGET_DIR"
    export CARGO_TARGET_DIR="work/traffic-streams-$run"
    for packet in tcp-stream-polls tcp-reports; do
      cargo +1.95.0 build --bins --release --offline --locked --manifest-path "$prefix-$packet/Cargo.toml"
    done
    python3 -B "$prefix-tcp-stream-polls/verify.py" "$CARGO_TARGET_DIR"
    python3 -B "$prefix-tcp-reports/replay.py" "$CARGO_TARGET_DIR"
  )
done
for opts in '--features async-tcp' '--features tcp-reports' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $opts
done
for name in first_party_byte_census_115 node115_catalogue '*transport*115'; do
  python3 -B -m unittest discover -s tests -p "test_$name.py"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Offline logs](validation.txt) cover 92 async, 101 reporting and 139 all-feature tests in both debug and release for the latter. The [earlier full repository run](../RE-012-node115-admission-diagnostics/validation.txt) had failures in 79 of 1,793 files and predates this change.
- Proof of change: Both builds reproduce the eight observed bodies. Tests check bitwise order, signed zero, signed infinities, subnormal values, NaN sign and payload, and tie stability at 14, 20, 21, 64, 65, 256, 257 and 1,025 entries.
- Runtime logs: [Offline validation](validation.txt) uses synthetic rows and local tests. No captured executable, public networking, chain action, private keys, hosted CI or container run.
