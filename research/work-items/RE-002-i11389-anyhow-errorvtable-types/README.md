# RE-002 #11389: the E of three anyhow ErrorVTables in node #115 (label fixes)

Static only, node #115 (SHA-256 a6e2897c...5301). No new windows and no byte credit: this packet corrects the labels of
11 windows that are already registered.

## Observations (types.json, offline.log)

- The anyhow 1.0.86 ErrorVTables at 0x640a500, 0x640a530 and 0x640a560 have six RELATIVE slots (object_drop,
  object_ref, object_boxed, object_downcast, object_drop_rest, object_backtrace).
- Each object_ref slot (0x16d44c0, 0x16d44d0, 0x16d44f0) is `lea rax,[rdi+0x38]; lea rdx,[rip+X]; ret`. X is the
  `dyn Error` vtable of E: 0x640a088, 0x640a100 and 0x640a1f0.
- The Debug/Display slots of those vtables are registered windows whose labels carry the symbol of the type:
  0x640a088 -> hyper::error::Error (0x2e85b70, 0x2e85d70); 0x640a100 -> http::error::Error (0x2e50480, 0x2e505e0);
  0x640a1f0 -> url::parser::ParseError Display (0x5d0a2e0).
- Slot 0 of 0x640a500 is object_drop::<hyper::Error> 0x16bf930 (RE-002-i11389-anyhow-hyper-error-object-drop). That fits.
- 0x16bf8e0 is referenced only by slot 0 of 0x640a530 and 0x640a560. 0x16bfab0 is referenced only by slot 4 of all three
  tables. The seven ErrorVTables that use 0x14cbce0 (labelled io::Error) reference neither. Both bodies drop only the
  LazyLock<Backtrace> at +0x10 and free 0x40 bytes, so E has no drop glue there.

## Inference

- E is hyper::Error, http::Error and url::ParseError, in that order. One E per table, from the dyn Error vtable that
  object_ref returns. The TypeIds compared by the three object_downcast bodies are therefore the TypeIds of those types.
  They cannot be recomputed here because TypeId depends on the crate StableCrateId.

## Label changes (relabel.py, idempotent)

- object_ref, object_boxed, object_downcast (9 windows): they now name E. The dcopy rows keep their copy method note.
- node115-fde-twin-16bf8e0 and node115-fde-twin-16bfab0 were labelled "io::Error object_drop_front". That was a wrong
  label (rule h): they are object_drop / object_drop_rest bodies folded across the tables listed above.

Reproduce: `python3 research/work-items/RE-002-i11389-anyhow-errorvtable-types/types.py --check` and `relabel.py --check`.
Test: tests/test_anyhow_errorvtable_types_115.py.
