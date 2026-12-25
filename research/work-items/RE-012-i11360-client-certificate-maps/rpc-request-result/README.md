# RE-012 #11360 | From malformed B2 response to result tag 47

Transport and node runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 242f1deda35ebc457ee46ae4b43d5340d7d2d577.

## Evidence

Change types: non-ui

Proof of change: rpc-request-display used a recording sink and supplied
the inner string. Here both format operations use the target's string
writer. [Native trace](native.txt) gives additional relocation pairs,
half-open ELF VA FDEs and hashes, then visited bytes from 0x5a6b8ba
through the move ending at 0x5a6bb7b exclusive, including nested calls.
The earlier poll and decode setup follows rpc-frame-slice. Each row
replays the indexed frame without the adjacent eight bytes. Start the
caller at 0x5a6b791 with rebased poll output, selector zero and limit
20,000,000. The input is the prior frame, never an injected error tag.

0x141e3a0 doubles literal lengths 22 and 13. The writer at 0x141e8f0
calls 0x141c980 when remaining space is short. Inner capacity doubles
from 44 to 88. Outer capacity grows from 26 directly to the required
88. 0x5a6b9b5 saves the outer triple before indirect destruction of
the inner wrapper. 0x5a6b9da sets BPL to 47. The zero and nonzero
+0xa20 branches converge at 0x5a6b9f8. The caller sets +0xa18 to
one between cleanup calls. It skips the 0x45 path and writes tag 47
at stack +0x1d8, the live string at +0x1e0 and a separate 24-byte
value at +0x1f8. The latter's meaning remains unresolved.

Test results: [frames.log](frames.log) lists source packet, one-based
row, decoded error, synthetic auxiliary capacity, output capacity and
length, growth pairs, modeled free sizes and actual message checked
against rpc-integer-display plus the request prefix. All 36 matched.
The replay separately replaces the saved output pointer at 0x5a6b9b5
with the released frame address. All 36 fail the live owner check.

Runtime logs: [offline.log](offline.log) compares Rust fork Display
plus packet-local nested formatting to interpreted #115 for 13 U32
and 23 U64 failures. Both strings match final capacities and lengths,
and the outer text matches byte for byte. This does not change the
separate TCP converter or demonstrate compiled identity.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(59807616e), locked offline dev build. Fork src/bincode-fork/src/error.rs
SHA-256 78a3352d27cea656c234c04656d846ee7ddfa31b4011b072e61ba5a71040f066.

```sh
set -eo pipefail
p=research/work-items/RE-012-i11360-client-certificate-maps/rpc-request-result
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" | diff -u "$p/offline.log" -
```

## Limits

Only reconstructed Rust runs natively. Preserve the native.py model
including the counted block drop with 872 bytes still on its ledger.
Use moving growth with copied bytes, scripted allocation, release and
memcpy, and cached capture byte one as in rpc-request-display. Alternate
synthetic auxiliary capacities 0 and 31 and seed stack +0x1b0 with a
marker. Treat 0x5a50650 and 0x5a44990 as returning boundaries recording
addresses and flag state. No cleanup internals, socket effects, success
arm, unwind, wire transmission, masks, registration or gate claimed.
Next trace how the caller consumes tag 47 after the timing call.
