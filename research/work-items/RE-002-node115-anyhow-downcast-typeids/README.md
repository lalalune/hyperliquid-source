# RE-002 #11389 · E in the anyhow object_downcast FDE twins of 0x14cba20

Static Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. No node, visor or probe execution;
probe/ is our own program and only prints TypeIds.

## Result

Label fix only, no new windows and no change of credit. 34 rows in research/byte-windows/fde-twins-foundation.json
were all labelled "anyhow object_downcast for timestamp errors (0x14cba20)". Each object_downcast::<E> compares
its TypeId argument with the 16-byte constant TypeId::of::<E>() at its rip-relative operand. The constants
differ between the twins, so the label named the wrong E for most of them. The canonical 0x14cba20 itself
compares alloc::string::String.

## Observations, see offline.log

- 34 twins, 16 distinct constants. 19 twins match a TypeId printed by probe/ under rustc 1.95.0, in
  typeids.txt: &str 6, String 4, core::fmt::Error 2, ParseIntError 2, TryFromIntError 2, std::io::Error 2,
  AddrParseError 1. They are now labelled object_downcast::<E>.
- 15 twins compare a constant not in typeids.txt, probably crate types. They are labelled
  "E not identified" with the constant and its address.
- Method check: the foundation window 0x14cbb70, labelled SystemTimeError object_downcast, compares
  c6368a1cac21032c234c69d8f2d42d3a, which typeids.txt gives for std::time::SystemTimeError.

## Limits

TypeIds of crate types need the exact crate version and features. The relocation destinations of the twins
stay unverified as before; the bracketed suffix of each label is kept.

## Reproduce

    cargo +1.95.0 run -q --release --manifest-path research/work-items/RE-002-node115-anyhow-downcast-typeids/probe/Cargo.toml
    python3 research/work-items/RE-002-node115-anyhow-downcast-typeids/relabel.py
    python3 tools/run_tests.py --only tests/test_anyhow_downcast_typeids_115.py

The probe output equals typeids.txt; relabel.py output equals offline.log; write.log is the --write run.
New code is MIT.

## Later names

[RE-002-i11389-anyhow-errorvtable-types](../RE-002-i11389-anyhow-errorvtable-types/README.md) named E for 0x16d4560, 0x16d45c0
and 0x16d45f0 from their ErrorVTables. `relabel.py` accepts those three labels because the `Error::type_id` method in the
`dyn Error` vtable of each named type returns the TypeId that the downcast body compares. They are still not in `typeids.txt`.
