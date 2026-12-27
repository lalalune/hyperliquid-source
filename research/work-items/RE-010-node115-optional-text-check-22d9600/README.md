# RE-010 #3919, #3920: check of an optional text, 0x22d9600 and 0x4d603d0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Components `exchange`
(0x22d9600) and `dex-registry` (0x4d603d0), after their callers. The check is first-party code, not a library function.

Question: which source gives the complete FDEs [0x22d9600,0x22d9874) and [0x4d603d0,0x4d60644)?

Result: **628 bytes each, all bytes outside 7 relocation fields equal in both (600 raw equal).**

## Observations

* The argument is an optional owned text. Without a text the answer is `Ok(None)`.
* A text of more than 100 bytes gives error 0x158. The text is released.
* The text is parsed as an exact decimal (0x43099f0) and converted to a double (0x5c44b40). A value below zero gives error 0x154, again
  with the text released. A text that is no number, or has no double, is accepted: the error of the parser is dropped.
* Otherwise the text is handed on unchanged. The answer has 112 bytes with a 16-bit tag; 0x1a2 stands for `Ok`.
* 0x22d9600 has four direct callers between 0x28ce218 and 0x28d6248; 0x4d603d0 has eight between 0x538d7a0 and 0x53a00f7.

## Inferences

* Names are ours. The node has the function twice; here two modules hold the same source.
* The step between the check and the function returns the checked text by reference: `text.as_ref().map(..).transpose()?`. The node writes the
  two error tags as 8-byte values. Only with a pointer behind the tag of an intermediate result does the build do that too; with a check that is
  called directly it writes 2 bytes, and the function has 626 bytes.
* The check itself is a plain function of another crate, which ThinLTO imports.

## Operands

`verify.py` follows every field into the node and compares what the build has there; [offline.log](offline.log) lists the results. The parser
0x43099f0, the conversion 0x5c44b40 and the release of the error 0x42320d0 are **stand-ins** in this harness: signature, position and use of the
result agree, their bodies do not. The allocator call and `_Unwind_Resume` are imports of the build.

## Reproduce

```sh
d=research/work-items/RE-010-node115-optional-text-check-22d9600
sh $d/build.sh work/optional-text-check
python3 -B $d/verify.py --objects work/optional-text-check
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_optional_text_check_22d9600_115.py
```

Needs rustc 1.95.0 and pyelftools. The allocator crate declares the jemalloc calls and is never linked. No node code is run. No
gate changes.
