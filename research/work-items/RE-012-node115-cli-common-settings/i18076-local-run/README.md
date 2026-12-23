# RE-001 #18076 · Which run options reach the value parser?

Component node-runtime, shared RE-012 constructor and hl-node delivery CLI.
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `064bf01124a451e757d67906794a225ac110e920`.
PR #18077 at ea7b3c220ff115eaac4b34a9ae1fa2977b782ba7 was reviewed as text only.

## Evidence

Change types: non-ui

Proof of change: The issue assumes a pending value or a repeated value in the
captured parser. The parent packet enumerates declarations and run-unknown
tests misspellings. This replay connects the actual five extension names to
the length and byte checks for primary names and aliases. See lookup.log for
raw linked ELF VAs, instruction bytes, call slots, FDE hashes and counts.

Both factory calls select 0x5656bf0. The replay decodes the entire factory and
constructor from FDE starts and checks the complete lists of calls via the
two observed slots. Parent name/length stores and bit 0x20 separate two values
from twelve switches (registration details in RE-012-node115-cli-option-registration).
The additional name serve-eth-rpc comes from the two pointer writes. No
contiguous ASCII occurrence of any of the five local names exists in the ELF.
That search alone would miss names assembled in pieces.

In [0x1630c90,0x16352c2), the option stride is 0x1e8 and flag stride 0xf0.
R15 compares against lengths at +0x1c8 and +0xd0 respectively. Alias records
advance by 24 with length at +8. All four equal-length calls resolve via
0x64df9f8 to bcmp. Zero returns select 0x1631c55 or 0x1631df5. Exhaustion at
0x1631bcc advances to flags and 0x1631d6c exits to 0x1631ed0.

Only loopback-peers (14 bytes) has a same-length candidate, batch-by-block,
which fails at byte zero. data-dir, http-bind, loopback-listen and dry-run
have none. Thus neither example gets past the first local name as a registered
value. An attached suffix after the '=' split at 0x1631b16 cannot change
that. With ordinary UTF-8 and unchanged default settings, the inferred result
is an unknown option before pending-value or repeat handling. See sibling
run-unknown for the two setting branches and diagnostic path through 0x1635940.
The local behavior in src/hl-node/src/cli.rs COMMON_VALUES and parse_args
cannot establish a target requirement for #18077.

## Reproduce

From repo root with Python 3.12.3, Capstone 5.0.7 and GNU readelf 2.42:

    p=research/work-items/RE-012-node115-cli-common-settings/i18076-local-run
    mkdir -p work/i18076
    python3 -B "$p/lookup.py" > work/i18076/lookup.log
    cmp "$p/lookup.log" work/i18076/lookup.log
    (cd "$p" && sha256sum -c lookup.sha256)

Runtime logs: lookup.log contains only static analysis. No captured execution.
The projection compares the parent constructor's set, without inferring iteration
order from declaration order. All 15 names hit, all 15 same-length final-byte
changes miss and four inverted conditional opcodes fail the edge checks.
No masks, compiler comparison, Rust change, whole-program alias completeness,
settings propagation proof, external helper implementation, gate or new byte
registration. The source comparison follows below.

## Pending and repeated values across the two Rust parsers

Second increment based on 0b470c656a1e086c98e5951c6ba289d125298b7c.
controls.py replays lookup.py and checks the captured comparison cases.
controls.log starts after the identical lookup.log prefix.

For the two 0x424 declarations, use the ordinary zero classifier local and
pending tag 1 established in RE-012-startup-output-settings-115/pending-run-values.
0x162cdfe checks mask 0x1000. For the double dash prefix and length >2,
0x162ce45 selects 0x162ce4f, returning one. The caller saves EAX in EBP
at 0x16311e9. The exact two-byte terminator check fails at 0x1631224.
With setting 0x25 clear, unsigned tag minus one below two at 0x1631265
skips the call at 0x1631277. The saved BPL bypasses the consume edge at
0x1631290. Consequently a following local name can fail lookup even when
a real option is pending. A known switch instead allows missing-value
validation. See sibling run-unknown and run-values for error precedence.

With successful callbacks, count two fails the below-two branch at
0x1651a10, and mask 2 is clear at 0x1651a16. The call at 0x1651a70
selects 0x1674f30, which references the 85-byte format at 0x43386c
and writes tag 13. Changing the threshold or enabling repeats removes
that count-two failure. These branches constrain the two captured options.

### Source results and limits

pairs.log contains argv, delivery output (values and flags or error),
and node-runtime output. The exact issue cases reproduce in both modes.
For the four local keys, 24 separate next-switch cases consume the switch
and 32 attached/separate repeat pairs keep the second string. The eight
attached -x controls retain dry-run. Eight trailing keys report missing.
The runtime rejects the local name in all 72. Of 32 captured-first cases,
20 diverge when the next name is local (including dry-run). The other 12
agree by error category on known switches, unknown controls and repeats.
These 104 pairs describe existing behavior. Zero mismatches in the log
means both observations met their respective expectations, including
the 92 deliberate cross-parser differences. No commands were dispatched.

Use rustc 1.95.0 (59807616e), Cargo 1.95.0 (f2d3ce0bd), debug profile,
and the commands in replay.sh. The locked offline build started on
064bf01124a451e757d67906794a225ac110e920 and finished after the first
coordinator pull. Both CLI sources, pending_run_values.rs and hl-node's
Cargo.lock were unchanged across that pull. A second locked build on
0b470c65 refused a lockfile update. In particular node115-restart-delay's
manifest gained a dependency on node115-restart-threshold absent from
its lock entry. No shared files were edited to compensate. For a clean
rebuild use the original source base with this packet present, or replay
against that initial build as tested here:

    bash "$p/replay.sh" --use-existing-build
    (cd "$p" && sha256sum -c comparison.sha256)

pending.log records all three existing tests run via rustc --test.
No clean second Cargo build or target runtime comparison is claimed.
On the initial base make doctor passed, make verify authenticated the
target but failed packet verification for src/node115-frame-stream/src/lib.rs.
make catalogue-check failed at byte_progress.py:390. On the pulled tree
load_registry found two unpinned references to
RE-012-node115-small-bodies-03/records.json. Neither check concerns this
unregistered packet. No full gate requested. The remaining decision is
whether the local CLI should adopt a separate consistency policy.
