# RE-006 #3915 · Order admission after spot book journal processing

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `f9da05f51bbdb6ffc24375b003743eac78660f8a`. Static offline analysis.

## Registration candidate for review

`0x5a22890..0x5a22901` is a complete 113-byte FDE. [wrap.rs](wrap.rs)
rebuilds the adapter with 103 raw equal bytes, 101/101 equal outside the
three ELF fields and **113/113 after independent placement**. The Rust
object also reproduces the 43 bytes of FDE instructions including padding
and the 12-byte LSDA. [offline.log](offline.log) contains the raw object
section, relocations, calculated fields and unwind bytes. No code is patched.

## Observations

The citation in src/node115-orderbook/src/price_shape.rs gives the previous
body's exclusive end. Instead, both 11,072-byte caller FDEs (0x55556a0,
0x55581e0) have a call at +0x1ae4 to the [book slot writer](../RE-006-i3915-book-slot-write/).
A conditional edge at +0x1b02 reaches +0x1ba0. The two calls at +0x1bcc
and +0x1c00 target the same journal routine within each caller (respectively
0x593cad0 and 0x593be40, also seen in the
[spot system order path](../RE-006-node115-orderbook-spot-system-order-match/)).
When the word at rsp+0x200 equals 1<<63, the branch at +0x1c27 falls
through to the wrapper call at +0x1c38. Otherwise it bypasses that call.
RSI points to rsp+0x208, RDX comes from rsp+0x78 and RCX from r12.
The caller reads a u16 at the output pointer rsp+0xf0 immediately afterward.
This is a local CFG path. It does not require every invocation to update a slot.

The adapter calls the ID helper with (1, incoming RDX, incoming RCX).
It moves 32 bytes from incoming RSI to output +8, stores EAX at +4 and
u16 200 at +0, then returns the output pointer. On unwind the LSDA range
[+0x15,+0x25) selects +0x53. Only a signed-positive first word causes
deallocation using the second word as pointer and zero flags, before resume.

## Independent binding and inference

The [two registered admission peers](../RE-006-node115-admission-error-wrap/)
at 0x2894640 and 0x517a600 have the same tag, payload stores and kind.
They take the error last and omit the returned pointer move. Both independently
supply all three destinations before comparison. The ID routine tests kind 1
and checks the index against a length at +0x10. The GOT's RELATIVE addend
identifies the foundation window node115-native-w3-tls-0320 for sdallocx.
The resume PLT jump resolves through the named JUMP_SLOT. For each ELF
relocation the verifier compares S+A-P (GOT slot for GOTPCREL) directly
with the field and compares all intervening spans literally.

I infer a shared spot admission error constructor at the orderbook/exchange
boundary. Exclusive ownership remains open. The Rust harness reuses only
digest-pinned Inner and Res declarations from the admission peers and the
[allocator module](../RE-006-node115-orderbook-p03-user-sweep-58f9f90/).
The String niche, other variants and names are models. The checked array
lookup is an ABI stand-in to retain an unwinding call, with its address
taken to preserve the kind argument. Its implementation, callers, allocator,
CIE/personality and linked image are outside this identity claim.

## Scope at tested base

Joining the [ownership packet](../RE-006-i3915-orderbook-ownership-inventory/inventory.tsv)
to catalogue windows by both endpoints gives 1,418 exact orderbook extents
among 1,460 rows assigned there, leaving 42 without exact windows. Of 150
unresolved rows, 136 lack exact windows (including this one), six match
orderbook and eight match other components. None of the 16 assigned leads
fell inside a registered interval. The 1,429 registered orderbook windows
have 53,135 raw differing bytes, including 206 outside relocations across
five windows (four user sweeps and HIP-3 admission). These overlapping
evidence sets cannot establish the full denominator. Mapping, build and
behavior remain accepted. Identity remains false pending ownership, missing
and differing bodies, data, call and final link closure. No registry edits.

## Replay from repository root

```sh
p=research/work-items/RE-006-node115-close23-orderbook-proof
mkdir -p work
rustfmt +1.95.0 --edition 2021 --check "$p/wrap.rs"
python3 "$p/verify.py" >work/close23-orderbook-replay.log
cmp "$p/offline.log" work/close23-orderbook-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) compiles only an object and parses the authenticated
ELF unwind header, FDEs and caller instructions. It requires rejection of a
flipped cleanup branch in a private comparison buffer and a helper placement
shifted by 16. No captured code runs. At this base `make doctor` passed.
`make verify` authenticated the node then failed in verify_packets with
`Packet file digest mismatch: src/node115-agent-erase-state/nonce.rs`.
