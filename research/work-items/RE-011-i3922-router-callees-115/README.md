# RE-011 #3922 · Three direct callees of the EVM method router

Which code does the router invoke at `0x2e38876`, `0x2e38b89` and `0x2e37674`?
Static target is Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. No captured code was executed.

| Complete target FDE | Rebuilt Rust instance | Direct call | Raw equal | 4-byte fields | Equal outside fields |
| --- | --- | --- | ---: | ---: | ---: |
| `0x1d782c0..0x1d78410` | `serde_json::from_str::<jsonrpsee_types::InvalidRequest>` | `0x2e38876` | 309/336 | 7 | 308/308 |
| `0x29f5f00..0x29f6229` | `http::Extensions::insert::<std::net::IpAddr>` | `0x2e38b89` | 725/809 | 21 | 725/725 |
| `0x2502450..0x2502740` | `ProfiledMutex::new` with a zero-sized payload model | `0x2e37674` | 652/752 | 25 | 652/652 |

The [shard](../../byte-windows/evm-rpc-router-callees.json) tags the first two
as published library instances. The first-party constructor at the EVM call site
is a cross-check against `node115-nr-dec24-w21-2502450`, which retains its
registration. The generic implementation is shared with other subsystems.
No change to a full-scope gate.

## Observations and interpretation

* The lookup future `0x2e38640..0x2e3941e` calls the
  [IgnoredAny probe](../RE-011-i3922-evm-rpc-json-from-str/README.md) at `0x2e386b7`.
  The previously unresolved `0x1d782c0` builds a string reader, calls `0x1f91a70` at
  `0x1d7830e` and accepts only tab, LF, CR and space after the value (bit mask
  `0x100002600`). Other trailing bytes call `0x1d75420` and the error path can release
  a string. The matching generic instance supports recovery of an ID from an invalid
  request. The inner struct deserializer and peek-error bodies differ in size.
* At `0x2e38b61` the same future takes the address of the field at `+0xe0`, clears it
  and passes it to `0x29f5f00` before the method hash call at `0x2e38bbd`. The callee
  allocates a 17-byte payload, probes a table using both halves of the type ID
  `0xa65ad9692065030d37ae65ed6e200eef`, and installs the vtable at `0x6443ed8`.
  Its null drop, size 17, alignment 1 and five methods agree with the `IpAddr` instance.
  Replacement calls the old entry's slot `+0x38`, corresponding to `into_any`.
  The 16 control bytes at `0x4557f0` all equal `0x53`.
* The builder `0x2e375a0..0x2e3863e` loads `0x6452dc0` into RSI at `0x2e37665`.
  Resolving its dynamic relocation gives `evm_rpc/src/method_router.rs`, length 28,
  line 58, column 33. The call constructs a profiled mutex. The formatted name includes
  `profiled_mutex/{name}/acquire_all` at `0x438af2`, with 1.0 at `0x4592b0` and
  0.8 encoded inline. A closure captures a 24-byte string and uses the table
  at `0x6431ac8`. The lock byte at `+0x2d0`, caller copy of `0x2d8` bytes and
  allocation of `0x2e8` bytes fit an Arc containing the specialized lock.
  The original Rust type spelling remains unknown.

## Reconstruction and comparison

[build.sh](build.sh) uses copies of the existing independent MIT
[ip semaphore](../RE-012-node115-ip-semaphore-constructor/README.md) and
[site constructor](../RE-012-node115-profiled-mutex-site-constructors/README.md)
probes. The latter is instantiated in [lock.rs](lock.rs) with Rust layout and a
concrete String parameter for its internal constructor. The observer layout and site
formatter remain stand-ins. [The other harness](harness/src/main.rs) takes the two
library function pointers directly. Its lock pins serde_json 1.0.152, jsonrpsee-types
0.26.2, http 1.3.1 and tikv-jemallocator 0.6.0. The selected versions and codegen flags
are a reproducing configuration. Historical build flags and exact versions remain open.

Both builds used rustc 1.95.0, LLVM 22.1.2, release overflow checks and ThinLTO.
Using 16 units without the cold inlining adjustment yielded a 323-byte JSON candidate.
Four units with LLVM cold-callsite threshold 100 produced the 336-byte instance with
inline cleanup. With the concrete String parameter the first lock attempt yielded 760
bytes. LLVM tail-duplication size 1 produced the shared unwind tail and 752 bytes.

[verify.py](verify.py) retains unmodified Rust ET_REL STT_FUNC bodies in
[bodies.bin](bodies.bin). [records.json](records.json) preserves the raw comparisons,
offsets, symbol names, linked probe bytes, both FDEs, CFI, LSDA tables, caller PCs,
operand bases and resolved destinations. The comparison excludes only compiler PC32,
PLT32 and GOTPCREL fields. It recovers the symbol base as field VA plus signed disp32
minus the object addend. The second halves of empty tables have addend 12. The
SHUFPD operand has addend -5 because a one-byte immediate follows it. GOT slots,
the unwind PLT import, constants, empty maps, vtable slots and same-link referent
consistency are checked separately. Source and target CFI and all 20 LSDA call sites agree.

The two Boat builds gave byte-identical unlinked bodies, fields and bindings by role.
Legacy Rust hash suffixes, LLVM anonymous labels and the linked placement of the format
template differed. The verifier checks each link independently and ignores those label
hashes and link-specific source addresses only when comparing rebuild identities. The
first build's full records are retained. A low-bit flip at every byte position, each
single field omission, short, long and shifted bodies are rejected. Probe tests exercise
JSON ID and whitespace boundaries, malformed requests and IPv4-to-IPv6 replacement.

The auxiliary checks in `helpers` find 11 equal-size helper bodies matching outside
their link fields, including eight distinct vtable targets. No extra windows are
claimed. Target and rebuilt sizes differ for `0x1f91a70` (1,932 vs 3,772),
`0x1d75420` (102 vs 207) and observer drop `0x24b4310` (188 vs 144).
A bound call target establishes the edge only. No transitive helper, full router
future, whole ELF, runtime behavior or first-party ownership gate follows from it.

## Reproduce

Run from the repository root on Linux x86-64 with Rust 1.95.0, Python 3.12,
pyelftools 0.32 and the locked crates cached. A normal locked Cargo fetch on each
manifest can populate the local cache before the offline builds. See
[offline.log](offline.log) for the two independent comparisons and tests.

```sh
d=research/work-items/RE-011-i3922-router-callees-115
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py"
mkdir -p work
out=$(mktemp -d "$PWD/work/router.XXXXXX")
bash "$d/build.sh" "$out/a"
bash "$d/build.sh" "$out/b"
python3 -B "$d/verify.py" --build "$out/a" --build "$out/b"
(cd "$out/b/input/router" && CARGO_TARGET_DIR="$out/b/router" \
 RUSTFLAGS="-Csymbol-mangling-version=v0" cargo +1.95.0 test --release --locked --offline)
python3 -B tests/test_evm_rpc_i3922_router_callees_115.py
```

The default replay and repository tests use the saved compiler evidence and Python
standard library. The full rebuild also re-extracts Rust objects and checks each linked
ELF against those records.
