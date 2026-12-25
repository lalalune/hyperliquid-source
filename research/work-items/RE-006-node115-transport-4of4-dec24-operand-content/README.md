# RE-006: compiled content behind transport's open data operands (#115)

Target: node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

`RE-012-i3911-transport-identity-closure`, point 5, lists 472 operands (as of commit `c8cc532789`) of matched transport functions for which no
packet recorded what the compiled operand points to. The code of these 89 functions is matched, and the address in
#115 is known. What was missing is the comparison of the data itself: text, constants, vtables, jump tables, statics
and panic Locations.

This packet compiles the 33 harnesses that already produce these functions, finds each function by its code, follows
every operand that reaches data (directly or through a GOT slot) and compares the content with #115. The reading and
the comparison are those of `RE-001-node115-operand-content-audit`.

## Result

| Class | all data operands | of the 472 open ones |
| --- | ---: | ---: |
| equal | 392 | 351 |
| equal, but compiled by the build-mode packet | 23 | 23 |
| panic Location, only path, line or column differs | 102 | 97 |
| open, the harness has a stand-in initializer | 1 | 1 |
| total | 518 | 472 |

* **Build-mode cell.** 23 operands name the `LazyLock` at `0x64f01c0`. The harnesses compile an older text for its
  initializer, so their own content differs and is stored as such. The same static compiled by
  `RE-006-node115-transport-4of4-dec24-build-mode-initializer` equals #115: state word and initializer `0x1568de0`.
* **Locations.** All 102 are Locations in both builds, and none of them is proven equal. 42 differ only in the path,
  60 also in the line or column.
* **Open.** `0x4784130+365` names the settings static `0x64f06c0`. Its initializer in #115 is `0x17785f0` (383 bytes);
  the harness has a 38-byte stand-in.

No window, component gate or progress number changes. Point 5 is not closed by this: 102 Locations and one
initializer are left, and so are the other rows of that packet.

## Notes on the builds

* `evm-decode` (`0x26ff830`): the packet's own 9 codegen units no longer give the code of #115, because
  `bincode-fork` has grown since. With 10 or 11 units the same source does. This packet uses 10.
* `rate-buckets` (`0x4784130`): built with the corrected path template and call from
  `RE-006-node115-transport-4of4-dec24-rate-buckets-call-once`.
* `file-readers` and `error-ip`: the lock files of the source packets name the registry. Here cargo gets the vendored
  copies from the checkout, and the lock file it writes must name no registry.

## Check

```sh
python3 -B research/work-items/RE-006-node115-transport-4of4-dec24-operand-content/verify.py --self-test
CLOSURE_PARALLEL=6 python3 -B research/work-items/RE-006-node115-transport-4of4-dec24-operand-content/verify.py --rebuild
```

The first command takes seconds. It judges the stored content again, checks each function's code outside its relocated
fields, each E8/E9 destination (start of an FDE, or the PLT) and that no data operand is missing, and requires that 18
changes of one bit or entry are rejected. The second compiles every harness twice, each time with an empty
`CARGO_HOME` and offline, and requires `records.json`. Nothing captured or built is run. The output is in `offline.log`.

Paths below the checkout or the build folder are stored as `~/...`.
