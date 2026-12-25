# RE-005 #3917 bridge flat request insertion and its outgoing references

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
at base 3625d893bb85081ffb771197eaf0ebedee535765. Original ELF VAs.
The parent packet establishes the 32 + 72 byte outer row and the nested
96-byte rows. The catalogue already measures these three alloc functions
separately. This checks whether **one** independent Rust instantiation
reproduces their connected calls and the insertion failure data.

## Reproduce

From the repository root with work/ present, Linux x86-64, rustc 1.95.0,
Python 3.12.3, pyelftools 0.33 and GNU binutils 2.42, run

~~~sh
d=research/work-items/RE-005-node115-bridge-request-mutation/flat-request-insert-links
python3 "$d/replay.py" >work/flat-request.log
diff -u "$d/offline.log" work/flat-request.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

The standalone probe uses the installed sysroot only. No Cargo resolution,
external linker or captured execution. The replay compiles twice with
`rustc --edition=2024 -O --crate-type=rlib -Ccodegen-units=16 probe.rs`
and compares all extracted object files. A preliminary single-object
build with --emit=obj gave 323 bytes for insert_mut against 320. This
profile is an observed match, not recovery of the original build flags.

## Evidence

- Change types: non-ui
- Test results: offline.log records equal builds and complete readelf FDE ranges. Each target byte was individually toggled at bit zero, including every displacement, and all 1030 mutations failed equality. Extended message and altered location controls failed too.
- Runtime logs: offline.log retains both unlinked and target bodies, relocation offsets, symbols, GOT records and the direct call bytes. Only static inputs were read.
- Proof of change: the call at 0x368932e inside 0x3689150 reaches 0x454e530. Its growth slot 0x64eaea8 resolves to 0x455f840 and both wrap copies call 0x45789c0. The latter's nine memmove references agree with the growth path's memmove import. The remaining transfer in grow uses memcpy. The unwind PLT reaches the _Unwind_Resume jump slot.

## Implementation and comparison

The probe models the nested map as a deque or tree with opaque qword
fields. Those types test layout and ownership hypotheses only. Unlinked
raw equality is 286/320 insert, 132/144 grow and 530/566 wrap_copy.
All three are relocation-only matches, zero raw-identical, zero unmatched
in this set. For each actual Rust RELA record of type PC32, PLT32 or
GOTPCREL the replay computes the signed displacement to the stated
address with addend -4. No bytes are masked. Equality after assigning
addresses checks the site and layout, without proving every assigned
callee. The diagnostic literal at 0x7d3dad spans 19 bytes, consistent
with the encoded immediate 39. The location at 0x648f368 matches all
24 file bytes plus the relocated 94-byte path at 0x44f0e9, line 2431
column 9. The adjacent literal is excluded.

## Results and limitations

No new window registration or gate requested. Retain these call and
data edges for review against the existing alloc windows. The panic
routines are identified by source references and target slots only.
This probe's drop glue has 47 bytes against 204 at 0x4532890 and its
38-byte grow_one differs from the target growth sequence at 0x43bc210.
Their semantics, unwind tables, transaction rollback and whole ELF
identity remain open. Next test whether owning nested values explain
the destructor difference.
