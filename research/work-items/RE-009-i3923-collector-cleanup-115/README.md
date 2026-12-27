# Live ABCI join collector and Zip cleanup (#3923)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. The node and compiler outputs are read as data.

The allocation failure edge in the live result collector at 0x5b30c10
reaches the Zip destructor at 0x5b1a1c0. Can its four destinations be
inferred without reading the destructor or its previous binding list?

## Method

Compile the original typed source generator from
[apply-block pair](../RE-009-i3923-apply-block-pair-115/typed.py) with its
extra specialization roots enabled. That switch is called `catchup` in
the generator. The **live** attribution here comes from the 224-byte
join at 0x4e44ef0 and the call at +0x7e, not the switch name.
Rust 1.95.0 builds a cdylib with ThinLTO and an inert linker. The
three- and four-codegen-unit runs use identical source. The original
rlib and its recorded gaps remain available in the earlier packet.

- Four units reproduce the join and the 410-byte result drop at
  0x5b232a0 outside their relocation fields. The collector has eight
  calls with the same forms and role order as in #115. Both frame
  records protect only the six-byte allocation error call at +0x86.
  In both landing pads the cleanup call is at +6 and the resume call
  at +14. The original flow check follows the 40- and 24-byte inputs
  into one 64-byte output row in both collector bodies.
- The collector's three ordinary sdallocx calls independently agree
  on slot 0x64df4a0, resolved by the image to 0x635de30. Its element
  drop and landing-pad cleanup give distinct direct destinations
  0x5b232a0 and 0x5b1a1c0. This is a call-order correspondence
  supported by the join, element drop and exception sites.
- Three units reproduce the 253-byte unlinked Zip destructor from
  [foundation zip](../RE-001-node115-foundation-zip/) byte for byte.
  With the four-unit collector's symbol map, write S + A − P to the
  zero compiler fields. The three GOT loads and the direct drop call
  raise raw equality from 242 to 253 bytes. The other 237 bytes never
  change. This is target-assisted placement using the caller. The
  previous binding list and destination body are not inputs to place.
- A same-size negative control matters. Four units also give 253 bytes
  for the destructor, with 123 differences outside its own fields.

## Limits

The four-unit collector still has 772 bytes against 787. The
three-unit collector has 605. Neither gets aligned-byte credit.
These are distinct compilation experiments, not one exact linked
image. No new catch-up collector match, gate change, whole unwind
identity or execution behavior is claimed. The Rust inputs retain
the original ABI assumptions and unresolved helper boundaries.

## Reproduce

From the repository root, with the pinned capture available, Python
dependencies installed and rustc 1.95.0 for Linux x86-64, run

```sh
python3 -B research/work-items/RE-009-i3923-collector-cleanup-115/verify.py --rebuild
python3 -B tools/run_tests.py tests --only tests/test_abci_collector_cleanup_115.py
```

Omit `--rebuild` to replay the stored objects and controls.
