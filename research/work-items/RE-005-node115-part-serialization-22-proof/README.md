# RE-005 #3907 — signed field at 0x2706cf2

Serialization, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference `9ec5f780ecdb112366fdb99e1096568d990782c7` plus the three
Rust files identified by hash in offline.log. Static offline analysis only.

## Observations

The signed-scalar packet located the middle call. Both 357-byte roots already
have registered matches. This check follows the middle caller's charge,
error exit and success spill. Addresses are linked ELF VAs. verify.py reads
CIE encoding and FDE pointers/ranges from .eh_frame, disassembles all five
ranges, checks direct jump destinations and resolves the two readers' and
slow helper's four-entry tables and RELATIVE call slots. offline.log retains
the focused instruction bytes, xrefs, ranges and full body hashes.

* Within 0x2706b60..0x2706f91 the call to 0x2cd79c0 at 0x2706c85 must
  return tag 0x12 to reach this field. At 0x2706c9b the dword at r14+0
  selects accounting when equal to one. Otherwise control skips to 0x2706ce0.
* 0x2706ca7 compares the qword from +0x20 against unsigned MAX−8.
  Above that, AL=2 reaches 0x2706e0f without a store. Otherwise +8 is
  stored at 0x2706cb5 before comparison with the limit from +8. JBE at
  0x2706cbc admits equality. Excess reaches the same failure path.
* 0x2706ce7 passes +0x10 as the cursor, clears EDX and calls 0x2935ae0.
  A non-0x12 tag branches to 0x2706e01. Both errors converge at 0x2706db2,
  publishing the inner tag at output+8 and outer qword 3 at output+0.
  Success spills the signed qword to rsp+0xa8 before calling 0x2cd7ac0.
  On the later success path 0x2706f0a..0x2706f19 copies it to output+0x80.
* Root A uses 0x58225c0 through 0x64e6c38 for lengths <=8. The slow
  marker advance precedes type rejection. Root B (0x5659e00) shares both
  helper destinations. Only A is called here. The previous
  RE-005-node115-signed-scalar packet describes the scalar mapping.

## Inference and limits

`src/node115-signed-scalar/claimed.rs` models that one field as a checked
claim followed by little-endian decoding. It starts after the preceding
successful field and ends before the next reader. Option and ClaimError
are logical types. No claim about valid arbitrary decoder tags, original
union padding, application names or reachability of every initial count.
The dependency-free no_std library supplies Cursor. Its existing library
and README are pinned by the original packet. An initial in-place edit
failed make verify on lib.rs, so both files were restored. The new module
is compiled by the integration tests and standalone comparison, outside
the public crate API. The downstream bincode-fork depends on this crate
and has its own read_i64 implementation. Linking both offline avoids a
dependency cycle. No new dependency, target execution, normalized bytes,
compiler identity, registration or gate requested. Next trace the enclosing
reader's initial count and field ownership.

## Evidence

Change types: non-ui

Test results: From repository root on Linux AMD64 run the following.
The replay records tool versions and uses Cargo locked/offline with two jobs.

```sh
p=research/work-items/RE-005-node115-part-serialization-22-proof
make doctor
make verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
```

Proof of change: Six existing tests and two new integration tests pass in
both profiles. compare.rs checks value or error, count and full suffix
against the downstream decoder. Python independently checks count, consumed
length and result against a static model using decoded immediates and
manually interpreted branches. All 20,528 cases agree across eight counter
states and 2,566 inputs (empty, every marker at lengths 1..10, five extra
nonminimal/extreme encodings). The byte check rejects a copied guard with
0x76 changed to 0x72. Applying that strict comparison to the model disagrees
on 5,132 cases. The first draft guessed 0x2935bb1 for marker 254 and failed
the table check. The actual entry resolves to 0x2935bb0.

Runtime logs: offline.log from the replay command above includes request
and response hashes. For marker ff, limit 7 rejects before consumption.
With limit 8 the eight-byte input consumes one and reports (9,12), while
the nine-byte input consumes zero and reports (8,12). All three store 8.
This is a static comparison with independent Rust execution.
