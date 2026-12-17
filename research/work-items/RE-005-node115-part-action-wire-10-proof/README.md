# RE-005 #3912 · TWAP cancel integer reservation failures on #115

Worker part-action-wire-10, action-wire. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. The tested source is the change containing this
packet applied to 60903ab09f9b391b119211d42f43c56793bb2669.

## Question and source scope

How many bytes survive when an integer write cannot grow the cancel buffer,
and which words reach the cancel serializer's caller? Previously the fixed
73-byte Preimage only supported successful writes.
The first integrated version passed 12 release tests but make verify rejected
the changed src/lib.rs digest. The earlier evidence pins that file and
tests/signing_input.rs. Both are restored. The new standalone unit
`src/node115-twap-cancel-signing-input/src/cancel_writer.rs` is compiled
by tests/cancel_writer.rs and the probe. It is not exported by the pinned
library. Tests check the 8 versus 9 byte case and compare both fields with
the real preimage builder at ten boundaries. No dependency change.
The permutation adapter points directly at node115-sponge-permutation/lib.rs.
The separate node115-twap-action-wire writer and its quantity adapter are
test dependencies. Its 0x46ac020 copy is outside this proof. The prior
RE-005-node115-twap-cancel-signing-input packet established successful
encodings and the 665-row corpus, excluding growth.

## Observations

[Raw output](raw.txt) provides selected Capstone instructions with bytes,
two direct xrefs, and five complete FDE hashes. The verifier checks the
index against .eh_frame records and follows local branches from each entry
with calls treated as returning. All 581 decoded instructions are structurally
reachable. This does not establish feasibility of every branch.

* At 0x46abfa4 and 0x46abfde the arguments come from a zero-extended dword
  at payload+8 and a qword at payload+0. Both calls target 0x3d517e0.
  Results other than 2 branch to 0x46abff6. The stores at 0x46abffb through
  0x46ac002 forward [0x8000000000000000, status, detail].
* Below 256, equality of length and capacity branches to growth before
  any byte store. Failure at 0x3d518e5 gives status 0 through either the
  direct zero store or cleared r13d. The sign bit of dl distinguishes
  fixint from 0xcc. In the latter path 0x3d51925 writes the marker and
  0x3d51934 publishes the new length before checking capacity again.
  The second growth failure at 0x3d519a5 retains r13d=1. Both paths
  write detail 0x2600000003.
* The 2/4/8-byte helpers at 0x3d51d10, 0x3d51f40 and 0x3d520d0 store
  cd/ce/cf, increment length and compare remaining space against 1/3/7.
  Each first growth failure clears r14d. Each payload growth failure
  returns r14d=1 before the byte swap and payload store. The parent
  supplies the same detail at 0x3d51891. Success returns status 2.

## Interpretation and limits

The slice represents unused space with every necessary growth denied.
This models the failure edges of 0x43bd550 for valid vector lengths.
Zero spare bytes commit nothing. With one through payload-width spare
bytes only the marker survives. No partial big-endian data is copied.
For example 2^32 with eight bytes free commits cf alone. With nine it
commits cf 00 00 00 01 00 00 00 00. The normal preimage still has room
for every typed input. No claim that it triggers a native allocation failure.

The Python comparison is a static interpretation of checked branch
conditions, operand values and stores. It runs only newly built Rust.
It excludes successful growth, allocator internals, panic handling,
success-slot padding, signing and outer processing. Next check propagation
beyond the serializer. The 626-byte 0x3d517e0..0x3d51a52 FDE is a lead
for compiler matching. No new registered windows, masks, byte identity
or gate credit. The other three assigned starts already have catalogue entries.

## Evidence

- Change types: non-ui
- Test results: 13 tests passed per profile including the new boundary test.
- Proof of change: 265 values times 11 spare lengths (0 through 10), including
  all byte inputs and wider transitions. 265 marker failures, 170 data
  failures and 2480 successes matched, including sentinel bytes. Changing
  the immediate at 0x3d51941 from 1 to 0 in a private instruction copy
  failed the operand check independently of the digest.
- Runtime logs: [offline comparison](raw.txt) and [test results](tests.txt).
  No captured code ran.

From the repository root with the pinned ELF and existing FDE index, run

```sh
p=research/work-items/RE-005-node115-part-action-wire-10-proof
d=src/node115-twap-cancel-signing-input
w=work/aw10
mkdir -p "$w"
make doctor
make verify
for flag in '' '--release'; do
  cargo +1.95.0 test -j2 --locked --offline $flag --manifest-path "$d/Cargo.toml" --target-dir "$w/target"
done
python3 "$p/verify.py" >"$w/replay"
cmp "$p/raw.txt" "$w/replay"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier runs the release integration tests and compiles probe.rs with rustc 1.95.0, edition 2021 and -O. Tool versions appear in raw.txt.
