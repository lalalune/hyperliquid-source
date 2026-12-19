# RE-012 #3911 · When does the IP limiter writer read the multiplier?

Transport, Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c4898211e5. This follows the [pretty serializer](../RE-012-i3911-alert-writer/)
and retains its unsuccessful writer result as a control.

One ThinLTO build now reproduces the writer at 0x4773b90, its
AlertConfig serializer at 0x4783f20, the shared JSON member at
0x4777cc0 and the MessagePack integer writer at 0x47789c0 outside their relocation fields. Only the writer adds a
transport window.

## Evidence

At ELF VA 0x477df30 the tracker constructor calls 0x4773b90. The writer
covers [0x4773b90, 0x4773eee), file offsets [0x4772b90, 0x4772eee).
The FDE and rebuilt STT_FUNC agree. The MessagePack path at 0x4773ccd
reads the threshold into r12 **before** the map header call at 0x4773cde.
After the error check, 0x4773cf2 tests the named-field flag at rsp+11
against zero and jumps over the key on equality. The key at 0x7e1c4f is
the same 27 bytes the [reader](../RE-012-node115-ip-config-file/) expects.
The write_str and write_uint calls are at 0x4773d08 and 0x4773d22.
The pretty JSON path calls 0x4783f20. The prepare and stage calls at
0x4773dcc and 0x4773de6 resolve to 0x15020f0 and 0x15024a0.

[The serializer](serialize.rs) snapshots the u64 before serialize_struct.
The [build](build.py) reuses the direct track_caller stage boundary,
reader roots and net-utils savep from the preceding experiment.
The two compile-only boundaries in the [locked harness](../RE-012-i3911-a-savep/)
supply signatures and do no I/O. The first five variants use serde 1.0.229,
serde_json 1.0.154 with raw_value, rmp-serde 1.3.0 and tikv-jemallocator
0.6.0. Library dependencies use the same release profile throughout.
The model and driver use eight codegen units, checked overflow, PIC
library bitcode and ThinLTO into a PIE driver.

## Implementation and comparison

[Raw output](offline.log) and [records](records.json) preserve all
eight writer results and reproduce the prior negative's compiler hash.
The optimization level varies for the model and driver together.

| Serializer | Level | Bytes | Raw equal | Equal outside RELA |
| --- | --- | ---: | ---: | ---: |
| Derived | 3 | 862 | 761 | 748/782 |
| Derived | 2 | 740 | Unequal extent | Unequal extent |
| Explicit early read | 3 | 858 | Unequal extent | Unequal extent |
| Explicit late read | 2 | 862 | 763 | 750/782 |
| Explicit early read | 2 | 862 | 794 | 782/782 |

The derived level-3 result loads after the header and compares with one.
Moving only the threshold read after serialize_struct at level 2
keeps the zero test and the full length but moves the map call four
bytes earlier. In the successful build its displacement moves from +331 to
+335 as observed in the target. The [replay](replay_save.py) uses the prior
binding validator for the joint build and requires every
native offset to equal its compiler offset. Only 9 GOTPCREL, 8 PLT32 and
3 PC32 fields, each four bytes with addend −4, are excluded from byte
equality. It checks their destinations, the three literal values, the
GOT targets and imports. FDE instructions and all 36 exception-table
bytes agree. FDE CIE reference, PC and exception-table pointer are
placement dependent. CIE and personality equivalence remain open.

## Joint build and pretty JSON member comparison

The level-2 writer leaves a 493-byte pretty serializer. The JSON caller
instead passes the original pointer from rdi through rbx to rcx at
0x4783f83. For the joint build the AlertConfig specialization keeps the
derived JSON implementation. Only MessagePack takes the explicit early
snapshot via a borrowed Named wrapper. This models the two distinct
observed access patterns. The Rust wrapper itself is an inference.
The pairs control keeps the generic writer and derived implementation
for both formats, yielding 748/782 bytes outside fields. The joint build
follows the derived serializer through the relocation at +103. [Member records](member.json) show the resulting same-build chain.

| ELF VA | Role | Bytes | Raw equal | Equal outside RELA |
| --- | --- | ---: | ---: | ---: |
| 0x4773b90 | Writer | 862 | 794 | 782/782 |
| 0x4783f20 | AlertConfig serializer | 518 | 482 | 474/474 |
| 0x4777cc0 | SerializeMap::serialize_entry | 1,241 | 1,170 | 1,145/1,145 |
| 0x47789c0 | MessagePack write_uint | 1,966 | 1,930 | 1,894/1,894 |
| 0x4787da0 | Finish grow | 233 | 217 | 217/217 |
| 0x4787e90 | Reserve | 142 | 130 | 130/130 |
| 0x4779320 | itoa unsigned write | 322 | 294 | 294/294 |

[The new build](member.sh) uses the existing net-utils lock with
serde_json 1.0.152, raw_value, unbounded_depth and itoa 1.0.11, plus
the prior allocator. It uses level 3 and 16 codegen units for the model
and driver. The additional [integer pair root](member.rs)
keeps the decimal formatter out of line while allowing string escaping
inside the entry. In the pairs control, changing that root alone to a scalar yields 1,618 bytes.
The earlier 1.0.154 and itoa 1.0.19 build produced 1,262 bytes with a
different integer formatting ABI. No original version or source use of
integer pairs is inferred.

The joint control with the net-utils adapter and rmp 0.8.15 reproduces
the parent but gives 1,980 bytes for write_uint. The rmp14 build compiles
the vendored rmp-serde 1.3.0 adapter against rmp 0.8.14 from the
node115-risk-settled-rmp lock and the same net-utils serde. This yields
a matching [0x47789c0, 0x477916e) body. At +403 the writer's relocation
names write_uint. Its 18 direct calls split evenly between finish_grow
and reserve. The integer writer has no LSDA and its object CFI has four
extra trailing DW_CFA_nop instructions.

[Member replay](member.log) checks the complete [0x4777cc0, 0x4778199)
FDE, all 24 four-byte fields, 256 escape bytes and 16 hex digits, the
unreachable diagnostic and ser.rs 641:42 location. The path differs.
The caller and member have equal CFI programs and no LSDA. The member's
eleven reserve calls and one decimal call bind matching helper bodies.
The integer comparison checks all 18 targets and requires the same reserve
body as JSON. The helpers' own operands remain unplaced. The scalar and paired probes
never run. The dependency body and the already registered serializer
and helpers receive no additional first-party credit.

## Reproduce

From repository root, Linux x86-64, rustc 1.95.0 (59807616e), LLVM
22.1.2, Python 3.12.3 and pyelftools 0.33. Use fresh build directories.

```sh
set -e
q=research/work-items/RE-012-i3911-alert-save
w=work/i77
python3 -B "$q/build.py" "$w/save1"
python3 -B "$q/build.py" "$w/save2"
bash "$q/member.sh" "$w/save1"
bash "$q/member.sh" "$w/save2"
python3 -B "$q/replay_save.py" "$w/save1" "$w/save2" >"$w/save.log"
diff -u "$q/offline.log" "$w/save.log"
python3 -B "$q/member.py" "$w/save1" "$w/save2" >"$w/member.log"
diff -u "$q/member.log" "$w/member.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$q/serialize.rs" "$q/member.rs"
python3 -B -m unittest -v tests/test_transport_a_savep_115.py
CARGO_TARGET_DIR="$PWD/$w/rust" cargo +1.95.0 test -j4 --offline --locked --manifest-path src/net-utils/Cargo.toml --features rate-files,serde_json/raw_value,serde_json/unbounded_depth --lib rate_config::file::tests::savep_
python3 -B tools/byte_window_overlaps.py
```

The two independent Rust tests check extension selection, null output
and both codec failures. Replay rejects a one-byte start shift, truncation,
and a bit flip in each of the 862 bytes including the displacements.
The serializer, member and unsigned writer reject another 3,725
single-byte changes and each truncated input. No captured code or driver ran. To regenerate use the replay command
with `--write`, then member.py with `--write`. Register using replay_save.py
with `--register`, stage this packet and run `make catalogue`.

## Results and limitations

One new transport window, zero raw-equal, one relocation-qualified.
The [object bytes](rebuilt.bin) are unplaced. The explicit read and
compiler settings are a sufficient reconstruction, with no claim that
the original source or build flags are uniquely determined.

Of the seven direct Rust callees, the extension comparison, unsigned writer
and pretty serializer agree outside relocations. The MessagePack header
and key writers span 713 and 1,307 bytes against 1,031 and 1,117. The two error closures span 197 and 182 bytes against 198 and
185. The stage and prepare boundaries are compile-only. Transitive calls,
data and vtable placement, whole-component identity and runtime behavior
remain open. Next try to recover the header and key writers in this same build. No gate change.
