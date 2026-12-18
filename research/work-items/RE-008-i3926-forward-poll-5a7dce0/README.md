# RE-008 #3926 · External transaction forwarding poll

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline c63211e846. Does one compiled future reproduce the
forwarding worker, including the two adjacent cleanup pads?

## Observations

ELF VAs throughout. The RELATIVE records at 0x64b8f20 and 0x64b8f38
bind destructor 0x5a3ad30 and poll 0x5a7dce0, with size 152 and
alignment 8 between them. The complete poll .text FDE is
[0x5a7dce0,0x5a7e357). The probe follows the rebuilt constructor
vtable to its callbacks and verifies the destructor in the same build.

* Three four-entry dispatch tables at 0x9399dc, 0x9399ec and 0x9399fc
  handle the nested resumptions. All twelve PC32 table entries agree
  after placement. The bad-state paths reference server.rs 193:58,
  net_utils/src/channel.rs 97:47 and Tokio unbounded.rs 167:47.
* The 0x5819960 pop calls at +0x1b0 and +0x1eb straddle waker
  registration. The inner receive decrements the auxiliary count for
  an item. Pending restores the cooperative budget, with defer tied
  to coop/mod.rs 397:13. Three references use the same Tokio CONTEXT
  TLS symbol in the object.
* The clone checks signed overflow at +0x28f. The worker assembles a
  20-byte origin and a shared input. The call at +0x2d4 references
  `consensus forward external tx` (0x93b75a). It constructs two counts
  of one and a vector in a 40-byte allocation. At +0x32b the temporary
  message is destroyed via 0x5a4bfb0. At +0x37f the call to 0x4f12d00
  uses the lock at network allocation +0x140, the shared encoding,
  `forward_external_txs` (0x93b777) and server.rs 200:34.
* The original buffer goes to the counted local task sender. Success
  reaches 0x581b6b0 via +0x3d3. Closed send reaches 0x5a4c620 via
  +0x432 before undoing the count. No live forwarding was performed.

## Independent model and limits

forward.rs and network.rs extend the MIT batch-20 layout, allocator and
counted sender. The probe changes the declaration order of Addressed
to place the origin expression first. The compiler still puts the
message at offset zero. Tokio 1.53.1 supplies the actual receive and
send code. The network payload, message variants and key type remain
layout hypotheses. Encoding and lock scope are opaque, possibly
unwinding call boundaries. Their bodies do not implement those operations.

The published value uses a separately owned Box with an explicit
two-count header. Only the worker's initial ownership and final release
are modeled. There is no conversion from a Box to a library Arc.
The release on the +0x5b2 cleanup path and the input Arc slow release
are distinct compiled symbols. Both give the same 57-byte object code,
both place to 0x5a8e7c0 through slot 0x64e4cb8, and both have matching
unwind metadata. No linker folding rule or general shared-pointer
implementation is inferred. The boxed disposal user in the probe steers
code generation. Removing it changes only the +0x5b2..+0x5d3 region of
the unlinked poll and changes two of 19 LSDA sites. The message drop
landing offset moves from 1458 to 1463, the scope pad from 1486 to 1458.
The same-size control matches 1,430 raw bytes. It receives no credit.

## Comparison

The two clean builds agree. Raw equality is 1,455/1,655. The 57 RELA
operands consist of 15 PC32, 15 PLT32, 24 GOTPCREL and three GOTTPOFF
fields. Each occupies four bytes. The second and third jump table
addends are 12 and 28. All other addends are −4. Only the three
register-preserving IE-to-LE transformations at operands +0x118,
+0x157 and +0x461 additionally mask their preceding three bytes each.
The repository comparator checks those instructions. All 1,418 remaining
bytes match. Object and linked CIE, CFA, personality and LSDA agree.

The verifier places all 1,655 bytes using the checked edge list and
the probe linker's TLS instructions. The target thread offset −0x1130
is an observed input, distinct from the probe's −0xb0. This is a
conditional placement check. Neither the TLS base nor the absolute
linker layout is predicted. The verifier flips a bit at every byte,
checking rejection by code, TLS rewrite or destination, and rejects
both one-byte extent mutations. See offline.log for hashes and operands.

Only the poll adds coverage. The destructor, receiver pop, task push,
closed task disposal and two releases are cross-checks. The message
drop is 585 versus 347 bytes, network release 417 versus 819, encoder
93 versus 383 and scope 134 versus 2,444. Additional transitive callees,
TLS destructors and callback implementations remain open. First-party
Location coordinates differ in the probe. Tokio line and column pairs
agree but source path prefixes differ. No whole-ELF or identity gate
change. Separate matches for 0x5a4bfb0 (batch 16), 0x5a8c530
(foundation) and 0x58610b0 (transport) do not resolve the differing
helpers in this build. Next test the batch-16 Outbound layout in this
worker, keeping the two 0x5a4bfb0 call sites and both landing pads.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, GNU ld
2.42 and rustc 1.95.0 (59807616e, LLVM 22.1.2), use fresh output paths.
build.sh checks the existing net-utils lock, builds offline with four
jobs and 16 dependency codegen units, uses four worker units, enables
overflow checks, forces inlining of recv and PollFn, and runs ThinLTO
at threshold 225 with forced imports and import limit 600. These are
probe settings. Each successful build emitted 1,389 import diagnostics
for unavailable definitions. The comparison link permits unresolved
allocator references. Neither linked nor captured code was run.

```sh
set -e
p=research/work-items/RE-008-i3926-forward-poll-5a7dce0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    out=work/forward-poll-$n
    bash "$p/build.sh" "$out" >"$out.log" 2>&1
    python3 -B "$p/census.py" "$out" >"$out/result.log"
    cmp "$p/offline.log" "$out/result.log"
done
objdump -d -Mintel --start-address=0x5a7dce0 --stop-address=0x5a7e357 artifacts/node/115/hl-node
```
