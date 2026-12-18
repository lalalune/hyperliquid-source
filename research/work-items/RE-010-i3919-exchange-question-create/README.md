# RE-010 #3919 | How does exchange carry a question through registration?

Exchange, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 79f4516c77a826bff4b3dd2bcd112601c9d95a12. MIT static probes.
One unmatched caller and corroborating helper comparisons. No registrations
or gate changes. All addresses are ELF VAs with exclusive ends.

## Evidence

The E8 at 0x2c60434 inside 0x2c5fa80 reaches 0x2c5d0f0..0x2c5d4ae.
The caller checks a word against 0x1a2 at 0x2c6043e, then reads the next
word-sized slot at 0x2c6044e on the nonempty success path. The compared
function has a 0x1e0-byte local frame. In order it does the following.

* 0x2c5d14a calls [validation](../RE-010-i3919-exchange-question-validate/README.md)
  via 0x64e7df8 to 0x3c08a60. It passes state at +0xd8, the incoming
  RDX, a copy of the 48-byte request and the address at +0x80. A leading
  dword of 1 takes the 112-byte error return at 0x2c5d15a.
* 0x2c5d28b passes 120 prepared bytes at RSP+0x160 to
  [application](../RE-010-i3919-exchange-question-apply/README.md)
  via 0x64e7e00 to 0x3c07ba0. The result begins at RSP+0xb0. R13
  takes the ID. Seven load/store pairs at 0x2c5d299..0x2c5d2f3
  take 104 bytes from RSP+0xb8 to RSP.
* A vector starts at +0x80. The range 0..1 at +0xb0 and +0xb8
  guards a singleton event at +0xc0 with discriminator 0x8000000000000001,
  the 104-byte row at +0xc8 and the ID at +0x130.
  The call at 0x2c5d3bb to 0x231e050 requests one element of size
  0x2c8 and alignment 8. Its LSDA interval [689,720) relative to
  the start leads to +907 on unwind. The landing pad calls 0x239dc90
  with the guarded element and bounds 0,1 then 0x2c8a810 with the vector.
* Success writes tag 7, the event tag, the row from RSP and the ID
  into the reserved slot, increments the length, then passes the
  vector to 0x241a3c0 at 0x2c5d45c. It returns the ID and tag 0x1a2.
  The process callee and caller beyond this site are outside the build.

## Implementation and comparison

The Rust probe uses a singleton array iterator as an unwind owner.
It forgets the guard only after successful reservation. The external
signatures model the observed call ABI. The context fields are opaque
prefixes. The initial by-value preparation and the application packet's
read-only transfer both pass a slot address. These are separate static
builds and do not establish a common callable Rust interface.

Two builds agree. The complete STT_FUNC and FDE each span 958 bytes.
849 raw bytes agree. 848 of 922 agree outside the nine four-byte
GOTPCREL and PLT32 fields with addend -4. The checker places each
observed target as S-P-4. All 74 remaining differences lie in the
90-byte row copy. The target copies offsets 96,80,64,48,32,16,0.
The probe copies in ascending order. Capstone checks the same six
16-byte moves and final-word transfer, disjoint source and destination
ranges and exact registers for each pair. It rejects an altered source
offset, truncation and extension. This establishes the same stack
writes, with no copy normalization or byte credit. The placed CIE
(32 bytes), FDE (76) and LSDA (48) agree. Across equal-length FDEs
the target pattern occurs once and the probe pattern never occurs.

The same build places all bytes of partial drop 0x239dc90 (119),
event drop 0x24388c0 (238) and vector drop 0x2c8a810 (194).
The checker rejects a changed bit in each byte, changed extents,
symbols and addends for these helpers. All three CIEs, FDEs and
LSDAs agree after placement. The event body has six candidate FDEs,
including two with different tree calls. Of six vector candidates,
three call 0x22feb40 and three call 0x5b0f5c0. Only the caller's
actual destinations are used. No twins count as new coverage.

## What is the second tree's key width?

The [risk clone](../RE-007-node115-risk-question-add/README.md)
left the second element type unresolved. The checker builds the
locked application probe in temporary directories, substituting
only the +0x50 tree's key and adjusting dependency paths. It follows
the emitted application symbol to the Question clone and that
symbol's two distinct recursive tree references at +0xa8 and +0xfc.
It then follows each recursive helper's own two cleanup references.

| Second key model | Application 0x3c07ba0 | Clone 0x3d37ae0 | Second subtree 0x3924af0 | Second cleanup 0x392f8e0 |
| --- | --- | --- | --- | --- |
| transparent u32 | 576 placed | 512 placed | 772 vs 773 | 55 differences outside fields |
| transparent u64 | 576 placed | 512 placed | 773 placed | 14 differences outside fields |
| original pair of u64 | 576 placed | 512 placed | 870 vs 773 | 849 vs 730 |

The first subtree at 0x39247e0 places all 773 bytes in all three
builds. Its cleanup at 0x38f0be0 matches 135/135 outside fields.
The second subtree at 0x3924af0 reads a word at RSI+R13*8+8 at
0x3924ba0 and a child at RSI+R13*8+0x70. Allocation arguments
at 0x3924b33 and 0x3924be0 are 200 and 104 bytes. These observations
and the compiled controls support an eight-byte key representation
for this BTreeSet model. Signedness, nominal type, ordering semantics
and field name remain unknown.

Two independent eight-byte builds agree. The two recursive helpers
match 673 and 677 bytes raw respectively, both 673/673 outside
25 fields and 773/773 after placement. The checker rejects redirecting
recursion to the other body. Both 84-byte FDEs, 32-byte CIEs and
76-byte LSDAs agree. Eight PC32 references per helper resolve to
two assertion strings and five Location objects. The comparator
checks object data and relocated paths to btree/node.rs and btree/map.rs.
All recorded targets are observed placements, not linker predictions.
The second cleanup differs at +67 and +428 by exchanging independent
MOV EAX,0 and MOV RDI,RBX instructions. Those bytes remain mismatches.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0 (59807616e, LLVM 22.1.2). Run from the repository root.
The event-append build function runs cargo +1.95.0 rustc -j 4
--quiet --release --offline --locked, selecting exch --lib with
-Csave-temps, opt-level 3, ThinLTO, 16 CGUs, overflow checks and
RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all".
Only the objects are inspected. Nothing captured or rebuilt is run.

    p=research/work-items/RE-010-i3919-exchange-question-create
    python3 "$p/verify.py" >work/question-create.log
    cmp "$p/offline.log" work/question-create.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x2c5d0f0 --stop-address=0x2c5d4ae artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x3924af0 --stop-address=0x3924df5 artifacts/node/115/hl-node

comparison.json retains input bodies, object fields, target destinations,
unwind records and controls, including unequal extents. No full data,
vtable, runtime helper or whole-component identity claim. Next resolve
the copy schedule and compare the record destructor at 0x22feb40.
