# RE-010 #3919 | How does outcome registration construct the two tokens?

Component exchange. Static Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference 8b70242328479d0e34542a870139a0927973baf0. Independent MIT
Rust probe. One relocation-qualified function, no gate requested.

## Evidence

ELF virtual addresses, ends exclusive. The only direct references found by
a full .text E8/E9 scan to the FDE 0x2c5cce0..0x2c5d0ef are calls from
0x2c5d4b0 at 0x2c5db01 and 0x2c5db11. Both use the same state pointer.
The caller reads the first result tag only after the second call, at
0x2c5db16. Calls to that caller occur at 0x27069a1, 0x2c6035c,
0x2c60d74 and 0x2c61424. See the [exchange outcome handler
mapping](../RE-010-node115-outcome-handlers/README.md). The assignment to
exchange uses the registration path, not the address bracket. Indirect
callers and original names remain unknown. census.json includes site
contexts, caller FDEs, the full target body and placement records.

* At 0x2c5cd0c the state word at +0xb8 is copied for decimal formatting
  with template 01 6f c0 00 at 0x43d137. The 32-byte argument carries
  that String followed by bytes 0 and 5. The key has twenty zero bytes.
  R8 is 100000, R9 is zero, and the last optional tag is 2. The call
  at 0x2c5cd90 targets the [request forwarder](../RE-007-node115-dex-registry-request-forward/README.md).
  A tag other than 0x1a2 returns its error before the tree search.
* With tag 0x1a2, the next word becomes an unsigned key. The tree at
  +0x290 is searched in eight-byte steps. Equality skips insertion.
  Null root or a missed leaf calls 0x26db6f0 at 0x2c5ce9d. The same
  probe produces its 236-byte VacantEntry::insert_entry specialization
  and places all six operands successfully. It is already registered
  as node115-coll-w12-26db6f0 and earns no additional window here.
* Two 20-byte allocations hold decimal u64::MAX and its clone. The
  constant at 0x4551a0 supplies the first 16 digits. The immediate
  0x35313631 supplies the final four. At 0x2c5cf27 and 0x2c5cf2f the
  writes produce a 0x32 prefix, eleven zeros and the eight-byte key in
  big-endian order. The clone starts at +24 in the same argument.
* The call at 0x2c5cf88 sends the key, another zero address, this
  argument, 1 and stack words 8, 0, 0 to 0x2c55a20. Failure propagates
  the error and frees both buffers. Success frees the clone, reads byte
  +0xb9a and calls 0x2c52480 at 0x2c5cfc9 with the original decimal
  slice and a final 1. Both branches free the original. Success returns
  tag 0x1a2 and the key. Allocation failures and unwind paths are included.

## Implementation and comparison

The probe models a BTreeSet of u64 and an address derived from a token
ID. The exact field types, units, option payloads and semantic names
are inferences. The unobserved context bytes and error variants are
layout stand-ins. The three non-inline adapters preserve call shapes,
with getters to prevent argument elimination. No claim for the adapter
bodies, allocator, format implementations, personality or whole ELF.
The earlier inline array variant also measured 1,039 bytes but emitted
the three prefix stores in the opposite order. Passing a borrowed
big-endian array to make_item reproduced the target order.

Two clean objects agree. One STT_FUNC spans the full 1,039 bytes.
967/1,039 raw, 967/967 outside 18 compiler-declared four-byte fields,
1,039/1,039 placed. Every field uses addend -4. Types are PC32 for
the two constants, PLT32 for direct calls and GOTPCREL for indirect
references. The checker binds offsets, symbol fragments and destinations
and verifies both constant payloads and the GOT relative relocations.
These are target-derived placements. No other equal-length FDE matches
the unmasked bytes. There is no vtable operand. The placed CIE (32 B)
and decoded LSDA (38 B) agree. The placed object FDE (80 B) differs
from the target (76 B) in the length word and four trailing zero bytes.
Unwind equality remains partial.

Controls reject a bit flip at every byte, truncation, extension, changed
symbols, addends, both data substitutions and shifted frame references.
A negative compile changes 100000 to 100001, address prefix 0x32 to 0x33
and format prefix o to p. This changes bytes 163 and 590 and the template
payload, while preserving the relocation layout.

## Reproduce

From repository root with Python 3.12.3, pyelftools 0.33 and Linux
x86-64 rustc 1.95.0 (59807616e, LLVM 22.1.2). The checker uses locked
offline cargo rustc release builds with ThinLTO, 16 codegen units,
overflow checks, opt-level 3 and save-temps. The unresolved externals
are allowed only for object inspection. Nothing built or captured is run.

    p=research/work-items/RE-010-i3919-exchange-outcome-token
    python3 "$p/census.py" > work/outcome-token.log
    cmp "$p/offline.log" work/outcome-token.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x2c5cce0 --stop-address=0x2c5d0ef artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x2c5daf6 --stop-address=0x2c5db25 artifacts/node/115/hl-node

Next trace the 0x2c55a20 and 0x2c52480 state updates and determine the
caller treatment of paired failures. No full component denominator or
runtime behavior is established.
