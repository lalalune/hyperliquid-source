# RE-010 #3920 · MainOrHip3 cleanup after JSON dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
DEX registry dependency closure. Both intervals are rust-core drop glue
under foundation, following the [batch 12](../RE-007-node115-dex-registry-identity-batch-12/)
classification. Static comparison only. No gate request.

## Evidence

[The dispatcher](../RE-010-dex-hip3-json/) at ELF VA 0x449f8d0
previously qualified with a 901-byte destructor against an 845-byte FDE.
In this build all 822 bytes still qualify, and the PLT32 fields at +543,
+761 and +804 name one 845-byte MainOrHip3 drop symbol. All three calls
reach 0x44e0e10. Both fields at +256 and +789 of that function name
the same drop of Option of Hip3StarState at 0x44e3970, including the
cleanup path. The normal path passes the field at +0x90.

| Exclusive interval | FDE / LSDA | Raw | Outside fields |
|---|---|---:|---:|
| 0x44e0e10..0x44e115d | 0x12a7cdc / 0x33c704 | 736/845 | 729/729 |
| 0x44e3970..0x44e3afa | 0x12a8248 / 0x33c9dc | 366/394 | 366/366 |

Both use CIE 0x103d604. The option body branches on the tree tag by
negating the first word and testing overflow, then skips the absent
case 0x8000000000000001 at +0x24. The nonempty deque path computes
22 bytes per row before deallocation. The bare star state destructor
at 0x3f38f10 is 362 bytes. Its caller at 0x3f385a0 handles absence
itself. These are separate compiler forms. No credit for these prior
comparisons, the dispatcher, or other object copies of the same drop.

## Reproduce

From the root on Linux x86-64 with pyelftools 0.33 and Rust 1.95.0

~~~sh
p=research/work-items/RE-010-dex-hip3-drops
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/dex-hip3-drops.log
cmp "$p/offline.log" work/dex-hip3-drops.log
~~~

The [driver](census.py) copies the MIT batch 12 harness at 16a85d6485
(tree b696ee2c9d9db3ca82aa5130c20da2f12bbe4c9d) under work/. It uses
the repository's locked serde_json 1.0.152 selection as in the dispatcher
probe and remaps the serde_json and hashbrown paths. The two standalone
consumer calls for Hip3StarState are removed. This retains the derived
reader of the optional field but changes the compiler's drop sharing.
With those consumers and an address-taken optional destructor the
same trial gave 901 and 362 bytes. These are codegen observations,
not evidence of the original consumer set. Offline locked Cargo, five
jobs, checked release overflow, ThinLTO, 64 library units, v0 symbols
and save-temps. The binary crate uses import limit 75. No inline replay.
The model and allocator assumptions of batch 12 remain in effect.

[bodies.bin](bodies.bin) contains unlinked rustc output. [census.json](census.json)
retains the differences, symbols, target-derived placements and unwind
records. The report assigns path-dependent ThinLTO suffixes ordinal
names after all checks. Only the 29 and seven four-byte RELA fields
are masked. Omitting each field and changing each entry opcode fail.
Changes to the option calls, Location, allocator slot and cleanup call
pass the mask but fail placement. Both hashbrown panic locations
at 0x647a820 and 0x647a910 point to 0x43b901, raw/mod.rs lines 2489
column 9 and 169 column 43. Both full records and paths match.

## Remaining gaps

[offline.log](offline.log) covers the two drops, caller and eight
other qualifying functions with CFI and LSDA checks. The two
dying_next instantiations targeting 0x3908620 differ at 766 bytes each
outside relocation fields, 0x390e8f0 at 765 and 0x39340c0 at 14.
The set iterator at 0x390d330 is 850 vs 834 bytes. These edges are
placed using #115. Code identity of those helpers in this build,
allocator and unwind runtime closure, transitive data and a full
link remain open. Next isolate the map drop at 0x39340c0 shared with
the Hip3Schema reader at 0x3ffbbf0.
