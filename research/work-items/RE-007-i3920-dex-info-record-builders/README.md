# RE-007-i3920: outcome question info builders (0x2f17210, 0x2f173b0)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue 3920 (dex-registry). Independent Rust under MIT.

## Result

Two newly registered windows, compiled from source with rustc 1.95.0 and compared with node #115:

| Window | Bytes | Raw equal | Component |
| --- | ---: | ---: | --- |
| `0x2f17210..0x2f173a9` | 409 | 361 | info-api |
| `0x2f173b0..0x2f175d5` | 549 | 497 | info-api |

Both bodies agree with the node outside the relocated fields recorded in `census.json`. Every relocated field of the node bodies
points at a function, a GOT slot or equal relocated data (operand check of `RE-008-alt-state-decoders/census.py`). The direct calls
differ in displacement only: the out-of-line `BTreeMap::clone` subtree helper, node `0x2f0c6c0`, and `_Unwind_Resume`.
The numbers are in `offline.log`.

## 0x2f17210: question info record

- Observed: called only through GOT slot `0x64e7068`, from the info-api handler `0x2a3a2c0` at two call sites. Each call follows
  `IndexMap::get_index_of` on a map whose buckets are 96 bytes; the argument is the bucket base, so the value is the first 80 bytes.
  The same handler drops its result with `0x29e1400`, registered as "Destructor of the settled question reply", whose layout is
  this record: String at 0x0, String at 0x18, BTreeMap at 0x40.
- Observed: the function reads the 8-byte value at `+0x30` first, clones the Strings at `+0x0` and `+0x18`, then clones the
  BTreeMap at `+0x38` (empty-map short cut, root unwrap with the `btree/map.rs` Location), and stores map, key, the two Strings and
  the id in that order.
- Inferred: the two 8-byte fields carry a niche, since rustc puts them ahead of the niche-less map, and the output struct is
  declared map first. `NonZeroU64` is used here; a reference compiles to the same body. The map key and value types are not fixed.
- Inferred, not proved: the names question, fallback outcome and named outcomes follow the outcome question rows reconstructed in
  `RE-007-i3920-dex-registry-outcome-encoders`. The owner is `info-api` (was `dex-registry`): the only references are the
  GOT calls from the info-api closures `0x2a3a2c0`/`0x2a3ceb0`, whose only callers are lock scopes called only from the
  `info_server/src/abci_state_info_handler.rs` polls; rule R of
  [RE-007-node115-dex-registry-outcome-owners](../RE-007-node115-dex-registry-outcome-owners/README.md) checks each hop.

## 0x2f173b0: name and description of an outcome or question id

- Observed: called only through GOT slot `0x64e7070`, from the info-api handler `0x2a3ceb0`. It calls the GOT lookup `0x469b1d0`
  with its second and third arguments swapped. That lookup, not compared here, resolves the id first in an IndexMap of 120-byte
  buckets and then in an IndexMap of 96-byte buckets (the map 0x2f17210 reads from), and returns tag 0 or 1 with the id and the row,
  tag 2 for neither, or an error; the u16 error tag uses 0x1a2 as the Ok niche, as in `RE-007-i3920-qtys-result-option-wrapper`.
- Observed: on Ok it copies tag and id as one 16-byte value, then for tag 0 and for tag 1 separately clones the Strings at row
  `+0x0` and `+0x18`; any other tag gives the None value 2. An error is moved out unchanged.
- Inferred: the lookup returns a three-variant enum (outcome, question, neither), not an Option, since the node tests 0, then 1,
  then falls through to None; the output kind is computed before the texts, which lets LLVM copy tag and id as one value. The
  stand-in lookup in `harness/u` only reproduces the signature and the result layout.
- Not established: the third function in the same GOT run, `0x2f175e0` (530 B, a deployer limit lookup that runs a rayon
  bridge), is not compared here.

## Reproduce

```sh
packet=research/work-items/RE-007-i3920-dex-info-record-builders
T=$(mktemp -d)
cd $packet/harness && CARGO_TARGET_DIR=$T RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked && cd -
python3 $packet/build.py --verify --rebuild $T/release/deps
```

`build.py --verify` without a rebuild checks the stored body against the node: digests, the relocation-qualified comparison and a
one-byte mutation that must fail.
