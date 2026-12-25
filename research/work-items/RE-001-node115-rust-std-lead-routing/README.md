# RE-001 node 115: caller routing of the uncompared sysroot:std leads

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Lane: small dependencies (rust-std), issue #11390, item "Move functions that are first-party code to their component".

Status: **inventory lead, not a proof of ownership.** This packet registers, moves and relabels no window and
changes no gate.

## Input

[leads.tsv](leads.tsv) is frozen at repository `5a4100a126` (2026-12-22): every row of
[owners.tsv.gz](../RE-001-node115-function-owners/owners.tsv.gz) whose owner is `sysroot:std` and whose start is
not inside any node115 window of the registry (shards and `research/byte-windows.json`): 127 functions,
196,809 bytes. All 127 have class `lead`: 97 by rule `library-location` (only std panic Locations), 29 by
`callers-dependency` and one by `symbol-order` (`0x4752e40`).

## Method ([route.py](route.py))

- Direct callers: every `E8`/`E9` rel32 in `.text` whose destination is the lead's start, and every
  `FF 15`/`FF 25` (`call`/`jmp qword [rip+d]`) whose `.got` slot holds the lead's address by an
  `R_X86_64_RELATIVE` entry, each mapped to the owners.tsv.gz row that contains the site. This is a byte scan,
  not a disassembly, so a match inside another instruction would be a false caller. Data slots: `R_X86_64_RELATIVE` entries of `.rela.dyn` whose addend is
  the lead's start (vtable and function-pointer slots).
- Vtable referents (only for a lead with no direct caller): for each data slot, the nearest address at most 8
  slots before it that a rip-relative `lea` in `.text` loads is taken as the vtable start, and the functions holding
  those `lea` sites stand in for callers. This is a heuristic: a `lea` of another object just before the vtable
  would be a false referent, so the route basis names the vtable and the referent functions.
- Route: walk up the callers for at most 4 levels. A caller is terminal when its owners.tsv.gz owner is not
  `sysroot:*`, or when a registry window covering it has a dependency other than rust-std, rust-core or rust-alloc
  (shown as `window:<component>/<dependency>`). One terminal owner gives that route; several give `mixed`.

## Result ([routes.tsv](routes.tsv); every count is in [offline.log](offline.log))

| Route | Functions | Bytes |
| --- | ---: | ---: |
| one first-party component (`component:*`, first-party `window:*`) | 90 | 147,163 |
| one vendored crate (`crate:*`, `window:*/vendored-crates`) | 10 | 7,287 |
| mixed owners | 21 | 36,609 |
| only std, core or alloc callers within 4 levels | 5 | 5,718 |
| no caller (rel32, `.got` or vtable referent) | 1 | 32 |

The first version of this packet (commit 389713f1d3) counted rel32 calls only and left 13 leads (19,350 B)
without a caller; 11 of them are called through `.got` slots. Four of those route to one component
(`0x1506840`, `0x15880c0`, `0x15a20a0` node-runtime, `0x1547310` foundation); seven have callers in several
components (`mixed`), which makes them shared helpers rather than one component's code. The two left are `0x474a790` (a vtable method; the vtable is loaded by the anyhow
function `0x47472b0`) and `0x54a4470` (32 B). With vtable referents (second revision) `0x474a790` routes to
crate:anyhow through vtable `0x6495008`, loaded at `0x47472b5` in `0x47472b0`; only `0x54a4470` is left.

Observations (`route.py --callers` lines in offline.log):

- `0x2bee670` and `0x54c9a90` (235 B each, same instructions) are each called once, from the dex-registry
  functions `0x28cd7a0` and `0x538cd30`. They force a `LazyLock` (Once state at `0x64f01d8`) and return
  error codes 0x76, 0x77 or 0x1a2.
- `0x1717300` (1,232 B) is called from the two alloy-consensus `Signed<TxEip4844>::hash` OnceLock initializers
  `0x17575a0` and `0x17578a0` (registered vendored windows). Four more leads, `0x172e280`, `0x29890a0`, `0x59fb2b0` (1,389 B)
  and `0x176f5a0` (1,254 B), have the same callee set (two calls to `0x144f4e0`) and are reached only through 77-byte
  `Once::call_once_force` closures registered as rust-std, so route.py reports them as `sysroot`; by that shape they belong
  with `0x1717300` to alloy-consensus (inference).
- `0x2343d20` (1,214 B, small-deps part list, not a std lead in owners.tsv.gz) is called once, from the foundation
  function `0x2cfd240`. It collects 40-byte records from a chain of a slice iterator and a BTreeMap iterator
  (`0x238fbd0`), converts u64 fields to f64 and divides by a power-of-ten table at `0x7cab68`, indexed by a
  byte at +0x49 of a 0x158-byte record. That is first-party code, not std.

- `0x5a34440` (3,935 B, small-deps part list, labelled as a `Once::call_once_force` closure, not a std lead in
  leads.tsv) has no direct caller. Its only data slot is `0x64b8a18`, the call_once entry of the vtable at
  `0x64b8a00` (drop `0x5a579d0`), which `0x5a6cbc0` (999 B) loads at `0x5a6ce58`. `0x5a6cbc0` is called from the
  node-runtime functions `0x2aeaef0` and `0x2cb6500`. The vtable is drop, size 0xb8, align 8, call_once
  ([vtable.py](vtable.py)), and the object right after it is the Location `node/src/node.rs:652:42`. The drop `0x5a579d0` is also called twice from `0x5a34440` itself. So the closure body is the
  initializer of a node-runtime once-cell (inference); it is not a std function.

Inference and limits:

- A route names the component that calls, and so instantiates, the code. It does not decide the dependency tag:
  a std generic such as a `Once::call_once_force` closure compiled for a first-party type is still registered with
  dependency `rust-std` under the routed component. A function that only inlines std calls is first-party.
- owners.tsv.gz owners are inferred (see its README). Routes can change when that table or the registry changes, so
  `route.py --check` compares the binary-derived columns (start, bytes, rule, direct callers, data slots) strictly
  and only reports how many routes changed.

## Reproduce

    python3 research/work-items/RE-001-node115-rust-std-lead-routing/route.py            rewrite routes.tsv
    python3 research/work-items/RE-001-node115-rust-std-lead-routing/route.py --check    compare with the committed file
    python3 research/work-items/RE-001-node115-rust-std-lead-routing/totals.py           category totals of the table above
    python3 research/work-items/RE-001-node115-rust-std-lead-routing/vtable.py 0x64b8a00 0x64b8a40
    python3 research/work-items/RE-001-node115-rust-std-lead-routing/route.py --callers 0x2bee670
