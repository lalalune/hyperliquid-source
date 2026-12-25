# RE-002 #3929 · serde_with_macros and the authorizationList address writer

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assignment base `ae37aeb883fc2edc9737440b36bb9758bf886eec`. The shared
checkout had advanced to `88a671d84d3e582265b3e927cf21a454937fe55e`
at first inspection. Git diff between these revisions showed no changes
under src/node115-db/vendor. The log pins the six source inputs individually.

## Finding

The pretty JSON path writes an address directly from bytes [104,124) of
each 128-byte record. This binds the open address call in
research/work-items/RE-002-i11389-p18-evm-auth-pretty by its argument,
encoding and helper destinations. The earlier packet supplies the proposed
SignedAuthorizationWire name and pretty writer context. This check uses
the ELF directly and takes no candidate bytes or offsets from a catalogue.

At 0x44f4940 the zero-state branch moves RSI to RCX, supplies the 17-byte
authorizationList key and tail jumps at 0x44f4954 to 0x46672e0. That
routine saves RCX in R15, loads the base and count at +8 and +16, and
computes base + (count << 7). At 0x466747f it calls 0x44f2b90 with the
cursor in RDI. After success it advances by 128 and compares against the
saved end. The element writer saves RDI in RBX. Its key references and
value argument offsets in output order are

| Key | Record offset | Evidence VA |
|---|---:|---|
| chainId | 0 | 0x44f2c2d |
| address | 104 | 0x44f2c64 |
| nonce | 96 (qword copied to stack) | 0x44f2cf8 |
| yParity | 124 | 0x44f2d1c |
| r | 32 | 0x44f2d3f |
| s | 64 | 0x44f2d62 |

The call at 0x44f2c99 reaches 0x3d40320. Its scalar path reads offsets
0 through 19 and uses lowercase digits at 0x455d40. Its alternate path
sets ESI to 20. Both converge on a 42-byte span starting at RSP+14
with a 0x prefix. The independent parity offset bounds the address.
This is consistent with the human-readable FixedBytes<20> branch of
alloy-primitives-1.7.3/src/bits/serde.rs. The Rust type and names are
inferred. No general Rust layout guarantee follows.

## Paired ELF observations

| Inferred role | Address path | Peer | Bytes |
|---|---|---|---:|
| Prefixed string | 0x3d40320 | 0x4e2dcf0 | 814 |
| Vectorized hex | 0x47358a0 | 0x4ef75a0 | 319 |
| String contents | 0x46708b0 | 0x50a3510 | 552 |
| Reserve | 0x43bd910 | 0x5963a10 | 142 |
| Grow | 0x43bd550 | 0x5963650 | 233 |

All five complete FDE ranges agree across 2,060 bytes per side with
28 checked operand pairs. The comparison excludes only four-byte
RIP displacements resolving to identical addresses and rel32 calls
resolving to paired entries. It checks even the equal raw grow-call
displacements, which reach different functions. All other bytes,
including local branches, must agree. The log includes raw hashes for
both sides. The shared dispatch slots 0x64dfa60 and 0x64dfa68 have
R_X86_64_RELATIVE addends 0x6500098 and 0x5cadd50. Other shared slots
are compared by VA only. The check stops at those slots and does not
compare unwind programs, runtime dispatch state or the whole ELF.

## Dependency interpretation

Under src/node115-db/vendor, serde_with_macros-3.25.0 is a host proc macro
(MIT OR Apache-2.0). Its src/lib.rs lowers the as attribute to Serde
with and As::<T>. In serde_with-3.25.0/src/ser/mod.rs this delegates to
T::serialize_as. The alloy-eip7702-0.6.4 serde-bincode-compat feature
enables serde_with with macros. In src/auth_list.rs the roundtrip test
uses this attribute on SignedAuthorization. Its adapter serializes a
derived four-field record with inner, yParity, r and s. There is no
flatten on that inner field. With ordinary Serde JSON semantics it
would introduce an inner key. The observed six sibling keys exclude
that specific adapter as the direct element serializer here. The regular
Alloy type does flatten inner, so flat keys alone cannot identify the
source type or exclude a different adapter. No build record establishes
serde_with_macros 3.16.1, 3.24.0 or 3.25.0 in #115. No gate change.

## Offline replay

Python 3.12.14, pyelftools 0.33, Capstone 5.0.7 x86-64 Intel detail.
From the repository root run

```sh
p=research/work-items/RE-002-node115-local23-serde-with-macros-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

In-memory controls move the address start to 105, overlapping parity
by one byte, and redirect the peer hex call to the valid string helper
at 0x50a3510. Both are rejected. No target execution or build.
