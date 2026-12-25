# RE-010 node #115: decimal texts and token prices of the reserve votes (six functions)

- Component: assets, exchange; dependencies: none. Issues: #3919, #3908, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `2b10308d52`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 6 complete functions of the node (5,069 bytes, 4,639 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x369f730` | 544 | main | `l1::usdc::usdc_px` |
| `0x42151f0` | 355 | main | `l1::fixed::fraction` |
| `0x4215700` | 245 | main | `l1::fixed::ltv` |
| `0x4493270` | 1,699 | main | `l1::fixed::rate_curve` |
| `0x46c7f50` | 1,113 | main | `l1::token_px::px_or_one` |
| `0x46c8670` | 1,113 | main | `l1::token_px::px_bound` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

## What the functions do

They belong to the borrow-lend reserves: the three copies of the `vote_global` executor (`0x28cd7a0`, `0x538cd30`, `0x5397b50`) call `0x4215700`, `0x4493270`, `0x46c7f50` and `0x46c8670` through GOT slots, and the oracle refresh `0x369a480` calls `0x369f730`.

* `0x42151f0`, `fraction`: a decimal times 10^14 as an integer. A remaining fraction, a negative value or a value of `i64::MAX` or more gives none; the internal error 0xac is built and dropped again.
* `0x4215700`, `ltv`: zero returns none (clear). Values above 1e14 or below 0.2 return code 4. A second ratio is derived, `(1 + v) / 2` from one half on and `2v / (1 + v)` below, and has to be 0.2 or more as well.
* `0x4493270`, `rate_curve`: four strings of at most 100 bytes (longer: error 0x158), each read by `0x43099f0` and `0x42151f0`. The result words are in the order of the strings. The fourth must not exceed 1e14 and first <= third <= second must hold, otherwise error 0xf1 with code 0xc.
* `0x369f730`, `usdc_px`: `px * factor` as a decimal, scaled half to even (`0x421e9d0`, mode 2) with the price decimals of the first pair of the token that is quoted in token 0. Every failure and a zero price give 0.
* `0x46c8670`, `px_bound`: no text keeps the stored bound (tag 0), zero clears it (tag 1), any other price is scaled like above (tag 2). No USDC pair is error 0xfa; a price that cannot be scaled or becomes zero is error 0xad.
* `0x46c7f50`, `px_or_one`: the same, except that token 0 itself always gets the raw price 1.

Offsets read from the node: tokens of 0x158 bytes at `+0x20`/`+0x28` of the spot metadata with size decimals at `+0x48`, wei decimals at `+0x49` and the pair list at `+0x58`/`+0x60`; pairs of 0x20 bytes at `+8`/`+0x10` with base and quote token first. Price decimals are wei decimals of the quote token minus size decimals of the base token (checked subtraction, `l1/src/spot_meta.rs:1055:9`). The field names and the names base, max, kink and optimal come from the behaviour model in `src/exchange/src/reserve_vote.rs`.

## What the code shows about the source (inference)

* The getter of a text returns `Result<&T, Error>` after a length test. In the node the address of the string ends up in the unused payload of error 0x158. Two of six getter forms tried do that: a trait check followed by returning the reference (used here), and `then_some(..).ok_or(..)`.
* `rate_curve` builds the result first and then calls a check on it by reference (`curve.check()?; Ok(curve)`); 37 other spellings of the final test that were compiled give other code or other registers.
* Error 0xf1 is a constant (`ok_or(CONST)`): the node copies all 112 bytes of it from read-only memory before each test.
* The price scaling with error 0xad is a function of another codegen unit that was inlined here: the node calls a different copy of the error's drop glue for it (`0x3d57b80`) than for error 0xfa (`0x46ec470`). In the harness it is `qtys::px`; its own compiled body has 297 bytes, like the two free-standing copies `0x274b760` and `0x57c70c0`. The same holds for the float conversion in `0x369f730` (`0x42320d0` next to `0x36dae30`).

## Harness and build devices

* `harness/errm`: a layout stand-in of the shared 112-byte error with 418 variants (from RE-001-node115-foundation-p07-decimal-pct, with a one-byte code in variant 241), the one-byte code enum, and stand-in bodies for `0x43099f0` and `0x421e9d0`. Those two bodies are not modelled; only the calls to them are compared.
* `harness/l1`: the compared functions. The modules are separate codegen units on purpose (see above). The functions are kept by function pointers in `src/main.rs`.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 19 referenced symbols: 10 equal body; 3 same length; 2 static or table; 2 different body; 2 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place<errm::Error>` | `0x46ec470` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | same length, 5 fixed bytes differ |
| `core::ptr::drop_in_place<errm::Error>` | `0x42320d0` | core::ptr::drop_in_place of the shared Error with address-taking I/O drop, calle (RE-001-i3925-vaults-error-drop) | same length, 5 fixed bytes differ |
| `core::ptr::drop_in_place<errm::Error>` | `0x3d57b80` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | same length, 5 fixed bytes differ |
| `errm::parse_decimal` | `0x43099f0` | exact decimal text with f64 fallback (RE-010-i3914-l1-shared-relocations-wave1) | different body: 275 bytes built, 502 in the node |
| `errm::to_units` | `0x421e9d0` | decimal to integer units with three rounding modes (RE-010-i3914-l1-shared-relocations-wave1) | different body: 56 bytes built, 740 in the node |

Panic locations in first-party files: the node names `l1/src/spot_meta.rs:1055:9`, `l1/src/spot_meta.rs:119:33`, `l1/src/spot_meta.rs:590:25`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-exchange-decimal-votes/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-exchange-decimal-votes/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
