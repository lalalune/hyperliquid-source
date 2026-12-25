# RE-002 · Which open data objects of node #115 do committed harnesses give once their crates are present and carry the node's directory names?

- Component ID: whole ELF, data sections. Issue #11363 (part of #3929).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The node was
  only read, never run.
- Source commit: harnesses, code windows and data windows as on `main` at `1ef784a97b`.
- Claim status: observation (equal bytes at the node's own addresses). Owners are an inference from the reading function.
- Scope: `.rodata`, `.data.rel.ro`, `.data`. No unwind section, no `.got`, no `.rela.dyn`. No gate is requested.

## Result

Two things kept data objects out of the [earlier](../RE-002-node115-data-objects-rerun/README.md)
[packets](../RE-002-node115-data-objects-recipes/README.md): harnesses that could not be built because the box lacked a crate, and
panic locations, whose text holds the path of the crate. Here the crates are present ([crates.tsv](crates.tsv)), and a compiler
wrapper ([remap.sh](remap.sh)) gives each vendored crate the directory name that the node records for it, for example
`/home/ubuntu/hl/code_Mainnet/z_vendor/<crate>`. The rules are unchanged.

It registers **5,518 objects, 182,676 bytes**, all raw-equal, with 2,963 checked pointer slots.

| Bytes in a registered data window | Before | Now | Of |
| --- | ---: | ---: | ---: |
| `.rodata`, `.data.rel.ro` and `.data` | 8,293,838 | 8,476,514 | 8,822,864 |
| of these, jump tables | 4,311,800 | 4,330,560 | 4,420,868 |
| of these, panic locations | 148,032 | 175,560 | 203,400 |
| of these, Rust vtables | 388,128 | 408,568 | 438,720 |

| Section, kind | Objects | Bytes |
| --- | ---: | ---: |
| `.rodata` text, referenced | 2,506 | 52,202 |
| `.rodata` text, length from a slice | 798 | 30,442 |
| `.data.rel.ro` panic location | 1,147 | 27,528 |
| `.rodata` binary data, referenced | 270 | 21,131 |
| `.data.rel.ro` Rust vtable | 419 | 20,440 |
| `.rodata` jump table | 55 | 18,760 |
| `.rodata` constant loaded by code | 177 | 3,958 |
| `.data.rel.ro` string slices | 61 | 3,000 |
| `.data.rel.ro` tokio task table | 16 | 1,280 |
| `.data.rel.ro` string pointer table | 26 | 1,192 |
| `.data.rel.ro` plain words, type undecided | 21 | 1,176 |
| `.data` plain words, type undecided | 3 | 681 |
| `.data.rel.ro` struct with pointers, type undecided | 4 | 360 |
| `.rodata` powers of ten, u32 | 4 | 160 |
| `.rodata` powers of ten, u64 | 1 | 152 |
| `.data` zero words, referenced | 3 | 104 |
| `.data.rel.ro` zero words, referenced | 1 | 88 |
| `.data` bytes smaller than a word | 5 | 14 |
| `.data` struct with pointers, type undecided | 1 | 8 |

| Owner tag | Objects | Bytes |
| --- | ---: | ---: |
| none (first party) | 1,156 | 25,482 |
| vendored-crates | 3,863 | 143,394 |
| rust-core, rust-alloc, rust-std | 280 | 7,301 |
| native-libraries, socket2 | 219 | 6,499 |

The ten builds that give the most:

| Build | Objects | Bytes |
| --- | ---: | ---: |
| `hyper-h2-tls.10` | 555 | 18,242 |
| `clap-parser-help` | 222 | 17,300 |
| `thinlto-sv1` | 670 | 15,664 |
| `thinlto-w3-revm41` | 151 | 7,578 |
| `vendor-w5-cli-chrono-rayon-rdb` | 231 | 6,802 |
| `vendor-w6-log4rs-chrono-hyper16` | 258 | 6,796 |
| `alloy-trie-update` | 203 | 6,753 |
| `reserve-reader-two` | 9 | 5,763 |
| `vendor-overflow-build1` | 168 | 4,821 |
| `spot-user-state-readers` | 2 | 3,920 |

[results.json](results.json) lists all 200 object directories, made by the 124 recipes of [recipes.tsv](recipes.tsv) that gave
objects. 59 of the directories add nothing that another build or window did not already give.

## Evidence

- [records.json](records.json): one record per object. Address, size, section, kind, compiled section name, build, offset and
  digest in `data.bin`, `R_X86_64_RELATIVE` slots with addends, and one reference that leads to it.
- [data.bin](data.bin): the compiled bytes of the objects, one after the other.
- [crates.tsv](crates.tsv): the 716 crate files copied from other machines of this project, with SHA-256. Every digest
  equals the checksum in a committed lock file. No package source is committed.

The five rules are those of the [rerun packet](../RE-002-node115-data-objects-rerun/README.md#evidence), and
[register.py](register.py) runs its code:

1. A compiled function equals a node function outside relocation fields. Its relocation names the compiled object, and the
   node's own operand or pointer slot gives the address. Nothing is searched by content.
2. The compiled bytes equal the node's bytes.
3. The pointer slots are exactly the node's RELATIVE slots of that range, and they lead to objects that are equal too.
4. A registered code window reads the object (4,593 objects), or a pointer slot of a kept or registered object names it (925).
5. No other registered window holds any byte of it.

Left out: 36,300 equal ranges that touch a registered window, 152 that hold only pointer slots, 697 that no registered code
reaches, 741 whose pointer slots differ, 1 inside a larger object.

**Panic locations (1,147 objects, 27,528 bytes).** File, line and column come from the compiler and the crate source. The directory in
front of the file name is given to the compiler, taken from the node's own strings. An equal location shows the same crate file, line
and column. It does not show where the original build kept its sources.

**Jump tables (55 objects, 18,760 bytes, 4,690 cells, read by 55 functions).** The case offsets are compiled. The cells are *placed*
at the #115 function and table addresses, the method accepted in #3929. This shows equal offsets, count and order, not equal placement.

**Pointer slots** compare as zero with zero. Their addends are the node's own `.rela.dyn` values and are no evidence for `.rela.dyn`.

## Reproduce

```sh
p=research/work-items/RE-002-node115-data-objects-crate-builds
(cd $p && sha256sum -c MANIFEST.sha256)
python3 $p/verify.py                                   # seconds, no build
python3 -m unittest tests.test_node115_data_objects_crate_builds
# the comparison itself; offline, about 4 hours on 4 cores; the crate files of crates.tsv must be in work/crates
python3 research/work-items/RE-002-node115-data-objects/scan.py
python3 $p/cargo_home.py $(git ls-files 'research/work-items/*Cargo.lock' | grep -v reth-workspace)   # private CARGO_HOME in work/ch
python3 $p/run.py                                      # writes work/dobj/captures
python3 $p/register.py --shards
```

[verify.py](verify.py) does not use the builds. It checks bytes, slots, addends and the recorded reference of each object against the
node, and that every jump-table cell leads to an instruction boundary of the function that reads the table. It then confirms that 7
changed inputs are refused (byte, address, size, addend, missing slot, reference, section). Output: [offline.log](offline.log).

rustc 1.95.0 (59807616e), GCC 13.3.0 and clang 18.1.3 for C code of the harnesses, Python 3.12, Capstone. Cargo ran with
`CARGO_NET_OFFLINE=true`; nothing was fetched. [plain.sh](plain.sh) replaces C objects by empty ones ([cc-empty.sh](cc-empty.sh)).
[fork.sh](fork.sh) and [partition.py](partition.py) build sources of other packets whose own
scripts delete the objects.

## Limits

- The recipes choose features, unit counts and flags that make a function match. They are build devices and say nothing about the
  original build. Equal data does not prove a type name either.
- Some first-party harnesses hold texts or field names that their packets read from the node earlier. For such texts equal bytes confirm the transcription and the reference, not an independent source.
- The builds ran once each on 2026-12-25; they were not repeated to compare digests.
- cargo_home.py writes the missing index lines from the Cargo.toml of each crate. 25 packages for other operating systems
  (android-tzdata-0.1.1, fsevent-sys-4.1.0, hermit-abi-0.1.19, hermit-abi-0.3.9, hermit-abi-0.5.2, hermit-abi-0.5.3, js-sys-0.3.108, kqueue-1.1.1, kqueue-sys-1.0.4, libredox-0.1.4, ntapi-0.4.3, r-efi-alloc-2.1.0, redox_users-0.5.0, schannel-0.1.30, schannel-0.1.31, wasm-bindgen-0.2.131, wasm-bindgen-macro-0.2.131, wasm-bindgen-macro-support-0.2.131, wasm-bindgen-shared-0.2.131, wasmtimer-0.4.2, web-time-1.1.0, winapi-0.3.9, winapi-i686-pc-windows-gnu-0.4.0, winapi-x86_64-pc-windows-gnu-0.4.0, winreg-0.50.0) are on no machine of ours. They have an index line from the lock file and are never compiled.
- A small compiled function can stand for several node functions. Each is compared with its own data.
- Section order, final placement and string merging of the original link are not shown.
- Not built, because a crate at the locked version is on no machine of ours: `RE-002-node115-hyper-server-units` profiles p1 to p3
  (serde_json 1.0.150), `RE-002-node115-alloy-chains-named` (alloy-chains 0.2.37), `RE-002-node115-ethers-signers-error-debug`
  (ethers-signers 2.0.14 and its dependencies), and the runtime harnesses `rt-deep-thinlto`, `rt-rlib-tls-ovf`, `rt-tokio-tls-net`,
  `rt-http-h2-tls` (tracing-serde, matchers) and `rt-sys-alt` (tracing-log 0.1.4).
- 346,350 bytes of the three sections are in no data window. The largest groups are text (90,197), jump tables (90,308), panic
  locations (27,840) and Rust vtables (30,152).

Next question: which harness gives the functions behind the remaining jump tables an equal length?

Registered elsewhere: `0x4527f0` by `node115-i3925-vaults-data-4527f0`, `0x4597b0` by `node115-i3925-vaults-data-4597b0`, `0x60d416` by `node115-i3925-vaults-data-60d416`, `0x60d41f` by `node115-i3925-vaults-data-60d41f`, `0x641cc1` by `node115-i3925-vaults-data-641cc1`, `0x641ccd` by `node115-i3925-vaults-data-641ccd`, `0x641cd3` by `node115-i3925-vaults-data-641cd3`, `0x641db0` by `node115-i3925-vaults-data-641db0`, `0x929d23` by `node115-i3925-vaults-data-929d23`, `0x929d2c` by `node115-i3925-vaults-data-929d2c`, `0x641d57` by `node115-i3925-vaults-data-641d57`, `0x7c1986` by `node115-i3925-vaults-data-7c1986`, `0x644181` by `node115-i3925-vaults-data-644181`, `0x7d2a5c` by `node115-i3925-vaults-data-7d2a5c`, `0x7d2a65` by `node115-i3925-vaults-data-7d2a65`. Another packet put the same function on main first, so this packet keeps its evidence without a window.
