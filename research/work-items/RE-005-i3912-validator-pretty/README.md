# RE-005 #3912 CValidatorAction pretty JSON at 0x53846e0

Action-wire, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Baseline 435cc5d468. Which validator changes does the pretty vote
writer pass to its nested a field? One first-party comparison, no
helper or twin registrations and no gate change.

## Evidence

ELF VAs, exclusive ends. In the [pretty vote](../RE-005-i3912-vote-pretty/)
root at 0x53bda70, the lea at 0x53bf1c0 takes the payload at +8.
The call at 0x53bf1f6 reaches 0x5438b20. That writer takes a at
0x924679 with length one, writes colon-space and calls 0x53846e0
at 0x5438b76. Its nonzero return path skips the success byte store.

The nested FDE [0x53846e0, 0x5384a54) dispatches on the first word.
At 0x53846ef..0x5384703 it adds 0x8000000000000001 modulo 2^64
and ANDs with the original sign mask. For valid Rust values the
result selects three paths.

* Zero branches to 0x5384855, register. It writes profile through
  0x510d230 and 0x51a9ae0. The test at 0x5384954 returns on error.
  On success it passes unjailed at +0x60 and initial_wei at +0x58.
* One selects changeProfile at 0x5384713. It writes node_ip, name,
  description, unjailed, disable_delegations, commission_bps and
  signer. The two text fields call 0x50756d0. The final call at
  0x538483f passes only the compound and the signer field pointer.
* The other path at 0x538487e quotes unregister using 0x50a3510.
  Both object paths finish via 0x5438fc0 at 0x53849b5.

## Implementation and comparison

[cv.rs](cv.rs) models the three forms with the MIT action crate's
profile, IP, text and signer types. Optional types and integer wrappers
remain inferences. An unwrapped u64 at initial_wei and three outlined
field calls preserve the observed argument shapes. This does not
establish their original types or invalid-discriminant behavior.

[build.sh](build.sh) stages the locked RE-010 rmp0814 harness and
adapts only private build copies of MIT serde_core 1.0.229 and
serde_json 1.0.154. It uses the compact operation probe's Vec string
writer with pretty formatting, outlines serialize_key, passes register
state through the inline emit helper and borrows state for the final
close. The close assumes an infallible Vec. Substituting consuming end
in both arms gives 904 bytes, including an extra state copy. The stock
action enum with the earlier gas probe's writer gave 737 bytes.

Two independent builds reproduce [bodies.bin](bodies.bin) and
[census.json](census.json). The entire STT_FUNC has 749/884 raw
bytes equal, 740/740 equal outside 18 PLT32, 16 PC32 and two GOTPCREL
fields. Each field is four bytes with addend -4. One qualified FDE,
zero raw-equal FDEs. [offline.log](offline.log) records 10 equal CFI
rows, no LSDA, both rejected one-byte extent changes and 884 rejected
single-byte XOR-1 mutations. The comparator checks all destinations
against the reviewed list, including the relative panic slot, both
error messages, the two diagnostic path suffixes and their line/column
pairs. It resolves the second message and location in another codegen
unit. No vtable operand observed.

Twelve of 15 distinct helper targets agree outside their own fields.
Register has three length differences, source/target in bytes. Profile
at 0x51a9ae0 is 500/511, unjailed at 0x5072220 is 297/291 and
initial_wei at 0x50877d0 is 586/258. The comparison leaves those
bodies, recursive operands, absolute diagnostic paths and linked ELF
identity open. Next isolate the profile's state move at struct end.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, Python 3.12, pyelftools 0.33,
GNU binutils 2.42. ThinLTO release with overflow checks, 13 dependency
units and eight final units. Run from the root in fresh directories.
Static only. No node, visor or probe execution.

```sh
p=research/work-items/RE-005-i3912-validator-pretty
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -Mintel -d --start-address=0x53846e0 --stop-address=0x5384a54 artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x5438b20 --stop-address=0x5438b90 artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x53bf1c0 --stop-address=0x53bf214 artifacts/node/115/hl-node
for i in a b; do bash "$p/build.sh" "work/cv146$i" >"work/cv146$i.log" 2>&1; done
python3 -B "$p/census.py" work/cv146{a,b} >work/cvreplay146.log
diff -u "$p/offline.log" work/cvreplay146.log
python3 -B -m unittest tests.test_action_wire_compiler_windows_115 tests.test_action_wire_i3912_direct_serializers_115
```

Initial recording used --record then --register through upsert_windows
in the action-wire shard, followed by make catalogue.
