# RE-002 #11388 fee-history poll owner transfer

evm-rpc / reth-rpc-eth-types, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 426929931de58989f36307b058c665458110dafe. MIT independent model.

## Reproduce

From project root with work/ present on Linux x86-64

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/poll-owner-transfer
python3 "$d/replay.py" >work/owner.log && cmp work/owner.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Versions in offline.log. Reuses poll-tag-flow and error-dispatch for
Capstone detail decoding, dispatch checks and ELF FDE validation. Only
owner.rs runs natively. Two std-only rustc +1.95.0 --edition=2021 -O
-C overflow-checks=yes -C lto=thin builds gave identical outputs.
The initial default edition lacked TryInto in the prelude.

## Evidence

Previously poll-cleanup-tail modeled free5 with independent stack inputs.
In the 8013-byte FDE at ELF VA 0x2a1fd20, outer state 0 at +0x2f0
dispatches through 0x601410 to 0x2a1fd5b. The word clear at 0x2a1fd6f
disarms both +0x2f1 and +0x2f2 before saving +0x10 and +0x18 into
rsp+0x1d0 and rsp+0x1f0. These are the only direct rsp-relative stores
overlapping those slots. All three direct loads belong to the guarded
call at 0x2a21c20. The same pair plus +0x20 passes through +0x58
to +0xa8, whose guard +0x2ee becomes 1.

Outer 3 with inner 0 at +0x2e8 enters 0x2a1fe06 via 0x601420.
It reuses +0x58..+0x6f without writing the stack pair or outer flags.
Both paths converge at 0x2a1fe1d. The comparison ends before 0x2a1fe68.
Fresh and resumed are inferred names. Reachability of the resumed
combination and an enabled free5 are unproven.

## Implementation and comparison

For each path the Rust transfer matches all 755 frame byte origins and
the presence and contents of the saved pair against a static instruction
walk. Token 256+i denotes input byte i, smaller values are literals.
The path is selected separately from tokens. Six mutations across the two
paths distinguished a displaced vector store, a cleared active guard,
an incorrect pointer load and an armed stack guard. Raw bytes and results
are in offline.log. No claim about indirect aliases, later calls, full
poll behavior, crate linkage or byte identity. No masks, registration
or gate requested. Next compare the normal +0x2f1 predicate and output
transfer with the unwind guard.
