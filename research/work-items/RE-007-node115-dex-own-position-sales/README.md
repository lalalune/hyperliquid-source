# RE-007 node #115: perp sale orders of a DEX account after a backstop (three copies)

- Component: dex-registry (lead; its only callers are first-party risk code). Issue: #3920.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for all names.
- Static comparison only. Neither the node nor the harness is run. No gate is requested.

**Result.** `0x276e270`, `0x5938fc0` and `0x593a150` (1,602 bytes each) equal the two instances of one function that rustc 1.95.0 emits for the harness in this
packet: equal length, no differing byte outside the 42 relocation fields, equal unwind program and exception table. The source is
independent code; it starts from the harness of [RE-010-node115-exchange-backstop-orders](../RE-010-node115-exchange-backstop-orders/README.md),
whose spot function is the twin of this one and stays in the build. Every field is bound; the stored bodies keep their empty fields.

## What the function does

1. The asset number divided by 10,000 is the DEX. Its state is looked up (`l1/src/dex_registry/clearinghouses.rs:11:29`, error 342 when missing).
2. The largest size is `notional_cap(None, asset, 1) / price` (`0x3d19870`).
3. The position size is multiplied by about `1 - exp(-interval / constant)`, computed as `1 - (1 + x + x*x/2)`. Without a constant, or with one
   shorter than the interval, it is the whole size. The product is rounded towards zero and capped by step 2.
4. The size is raised to `12,000,000 / price`, rounded up. Nothing happens if it is still zero.
5. An order (asset, side, price, size, reduce-only flag, time in force 1, no client id) goes through the counted account wrapper as a trait method
   of `l1/src/clearinghouse/cl_trait.rs` (caller location 720:28).
6. The reply is dropped. For a success, and for error 200 with its ninth empty payload, the lazily initialized build mode (`0x64f01c0`) is read first.

This agrees with step 5 of [RE-007-node115-i3916-risk-step-whole](../RE-007-node115-i3916-risk-step-whole/README.md). The copies differ only in the state
type: the DEX list is at `+0x7c0` or, for the recording exchange, at `+0x1330`; they call the wrapper of the plain, timed and recording exchange (`0x2c3c2b0`, `0x558fe10`, `0x558ee20`) and other copies of two drop functions.

## What the code shows about the source (inference)

- The optional user of the notional cap is a by-value argument of an inlined function: its stack slot is reused by the order afterwards.
- The action closure captures, in this order, the asset by reference, the order, the user by reference and the optional second part.
- The error of the DEX lookup is built eagerly (`ok_or`) and dropped by the crate's own copy of the drop function (`0x44e0810`), while the reply
  uses another copy (`0x277e390`). The build has the same split.

## Operands

Constants, texts and library locations are compared by content. First-party locations (`qtys/mod.rs:848:1`, `cl_trait.rs:720:28`, `clearinghouses.rs:11:29`)
are only checked to be first-party locations; the harness has its own lines. Compiled callees marked "different body" are stand-ins for functions that
are matched elsewhere or have layout stand-ins as types; they are tied to the node only by their place in this function.

<!-- referents -->
| Compiled symbol | #115 address | Registered there as | Compiled body |
| --- | --- | --- | --- |
| `_RNvMs0_NtNtNtNtCsjrHSEGnQ3l9_3std3sys4sync4once5futexNtB5_4Once4call` | `0x5c87d50` | node115-std-5c87d50 rustc 1.95.0 _RNvMs0_NtNtNtNtCsjrHSEGnQ3l9_3std3sys4sync4once5futexNtB5_4Once4call | equal body |
| `_RNvNtCsgEmfK2I1SDS_4core6result13unwrap_failed` | `0x1680c30` | node115-std-1680c30 rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core6result13unwrap_failed | equal body |
| `_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup` | `0x1680cab` | node115-std-1680cab rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup | equal body |
| `_Unwind_Resume` | `0x63f0a50` | not registered | static or table |
| `_ZN2l14perp14State$LT$_$GT$24with_abstraction_counted` | `0x2c3c2b0` | node115-node115-abstraction-perp-counted-2c3c2b0 Exchange::with_abstraction, counted form, for a perp order: a | different body: 312 bytes built, 1356 in the node |
| `_ZN2l14perp14State$LT$_$GT$24with_abstraction_counted` | `0x558fe10` | node115-dex-registry-abs-w3-nrl-timed-558fe10 TimedExchange::with_asset_no_rate_limit wrapper (0x558fe10, 1,38 | different body: 312 bytes built, 1387 in the node |
| `_ZN2l14perp14State$LT$_$GT$24with_abstraction_counted` | `0x558ee20` | node115-dex-registry-abs-w3-nrl-rec-558ee20 RecordingExchange::with_asset_no_rate_limit wrapper (0x558ee20, 1, | different body: 312 bytes built, 1387 in the node |
| `_ZN2l14sale41_$LT$impl$u20$l1..clearinghouses..Dex$GT$12notional_cap` | `0x3d19870` | node115-re004-notcap-assets-3d19870 PerpMeta::notional_cap(&self, user: &Option<Address>, asset, n) -> u64: mu | different body: 64 bytes built, 545 in the node |
| `_ZN4base10BUILD_MODE.llvm.14589833323342656886` | `0x64f01c0` | not registered | static or table |
| `_ZN4core3ptr32drop_in_place$LT$errm..Error$GT$` | `0x277e390` | node115-xcopy-277e390 exact copy of node115-re004-deploy-drop-50f0280 (0x50f0280); every callee and data refer | different body: 842 bytes built, 755 in the node |
| `_ZN4core3ptr32drop_in_place$LT$errm..Error$GT$` | `0x5951270` | node115-abci-check-drop-5951270 ABCI action check result cleanup, inlined inner dispatch (0x5951270) | different body: 842 bytes built, 815 in the node |
| `_ZN4core3ptr32drop_in_place$LT$errm..Error$GT$.llvm.7031727839882606140` | `0x44e0810` | node115-fp-action-dispatch-error-drop-copy-error_drop-c44e0810-44e0810 Action wire error_drop error drop copy  | equal body |
| `_ZN4core3ptr37drop_in_place$LT$l1..perp..Placed$GT$` | `0x2775db0` | node115-xcopy-2775db0 exact copy of node115-nr-w11-2c85af0 (0x2c85af0); every callee and data referent is equi | different body: 675 bytes built, 584 in the node |
| `_ZN4core3ptr37drop_in_place$LT$l1..perp..Placed$GT$` | `0x5946950` | node115-p08-row-map-drop-5946950 core (rustc 1.95.0 sysroot) drop_in_place for (Vec<row>, L1Map<20-byte key, V | different body: 675 bytes built, 660 in the node |
| `_rjem_sdallocx` | `0x635de30` | node115-native-w3-tls-0320 tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_s | not compiled by this harness |
<!-- end -->

## Harness

`errm` is the layout stand-in of the shared error (112 bytes, 418 variants); `base` holds the build mode with a stand-in initializer; `num` the float
helpers; `jem` the allocator symbols. The reply is an 88-byte layout stand-in. `keep` and `forget` only keep the instances and drop functions alive.

## Reproduce

```sh
python3 -B research/work-items/RE-007-node115-dex-own-position-sales/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the command above.
