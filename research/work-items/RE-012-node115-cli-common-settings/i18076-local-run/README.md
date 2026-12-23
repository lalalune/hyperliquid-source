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
registration. Next compare both current source parsers on the exact issue cases.
