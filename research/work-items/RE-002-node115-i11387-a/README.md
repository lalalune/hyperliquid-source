# RE-002 #11387 · Tokio net and the Mio socket dependency on #115

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Checkout `45bdeafe4ff102700e1fd6186ba8396f6b380345`. Non-UI build provenance.
Scope is this packet only. Can one locked Mio build account for all four
socket bodies, and which candidates can supply Tokio's net dependency?

## Issue assessment

The supplied lalalune #11387 acceptance problem remains valid on this checkout.
The JSON pins and [table](../RE-002-i11387-crate-version-table/README.md)
already landed. Running the table's check_lock.py against src/hl-node/Cargo.lock
reports 24 matches, 8 conflicts and 99 missing directory rows. This is a
lock comparison, not a count of crates absent from the repository. The
issue tracker was not queried. The table marks Mio weak with one Location.
The [socket inventory](../RE-002-node115-rust-mio-sockets-bindings/roots.tsv)
lists 1.2.0/1.2.4 for bind. [Listener retry](../RE-012-node115-listener-retry/README.md)
already tested 1.2.5 bind. [Descriptor conversion](../RE-002-node115-dep-rust-std-os-proof/README.md)
already identified the stream path with an independent probe.

## Observations and new evidence

One fresh Cargo build from the hl-node lock now tests **all four** against
the same Mio 1.2.5 rlib. Tokio 1.53.1 references the exact mangled bind symbol
defined by that rlib. Three decoded target caller FDEs contain calls via
RELATIVE slot 0x64e70a8 to the listener. The log gives the sites. The
target caller names remain inferred. The seed catalogue has no inferred seeds.

| Mio body | ELF VA | FDE bytes | Equal outside relocations | Fields |
|---|---|---:|---:|---:|
| TCP accept | 0x475b050 | 260 | 248 | 3 |
| Unix pair | 0x475b160 | 175 | 135 | 10 |
| TCP connect | 0x475b2e0 | 271 | 239 | 8 |
| TCP bind | 0x475b3f0 | 305 | 277 | 7 |

The two pair definitions have the same object text SHA-256. Resolving
both PC32 Location references through each object's R_X86_64_64 pointer
selects std UnixStream 707:61 twice. UnixDatagram 976:63 fails both.
Only the prefix through /library/ is discarded for path comparison.
This directly tests the competing monomorphizations from the locked source.

The verifier checks PC-relative start and extent in .eh_frame against
work/index/node-115-fde.tsv and full linear decoding. The 899 fixed bytes
exclude 28 four-byte fields with addend -4. The log records object offset,
ELF relocation type and target destination. GOT imports and PLT unwind
are checked by dynamic symbol. The expect_failed destination uses the
prior binding at 0x1680bd0. The connect drop call reaches 0x475b210.
Its actual rlib definition measures **172 bytes versus 206** in #115.
The existing [drop comparison](../RE-002-node115-wave20-alloc-drop-link/README.md)
uses separate glue. No helper identity, unwind table equality, complete
linked match or gate credit follows. All four windows are registered already.

## Conditional pin and limits

Cargo metadata and the vendored Tokio manifest give the following constraints
if #115 used this public Tokio net edge without a patch. Filtering only the
table's unversioned rows yields these source candidates.

| Edge | Required | Remaining table versions | Tested lock and resolved features |
|---|---|---|---|
| mio | ^1.2.0 | 1.2.4, 1.2.5, 1.2.6 | 1.2.5 net, os-ext, os-poll |
| socket2 | ^0.6.3 | 0.6.5, 0.6.7 | 0.6.5 all |

This excludes Mio 1.0.2 for this edge even though its panic coordinate fits.
Other consumers can still use older socket2 releases. The test establishes
a sufficient local build configuration for the fixed bytes. It cannot
identify a unique release, recover the full target feature set, distinguish
private patches or settle the shared libraries. The one-CGU Mio control
changes bind/connect lengths to 365/289 and loses both standalone helpers
among the four searched symbols. The verifier rejects bit flips at bind
offset zero and in the listen displacement at +0xee.

## Offline reproduction

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU ar/nm 2.42, rustc
1.95.0 (59807616e), cargo 1.95.0 (f2d3ce0bd). Existing licensed paths
src/net-utils/vendor/{tokio-1.53.1,mio-1.2.5,socket2-0.6.5,libc-0.2.191}
remain in place. No external downloads or captured execution. replay.py
contains the Cargo argument lists, using --locked --offline and -j2,
release opt-level 3, 16 CGUs, overflow checks, unwind, lto=false.
The control appends -Ccodegen-units=1 to Mio only. Cargo warns about
the unused zerocopy patch. make doctor passed. make verify stopped at
the pre-existing tools/elf_index.py packet digest mismatch.

From the repository root with the authenticated ELF and FDE index present

```sh
set -eu
p=research/work-items/RE-002-node115-i11387-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" >work/i11387-a.log
diff -u "$p/offline.log" work/i11387-a.log
```

The separate issue check was
`python3 research/work-items/RE-002-i11387-crate-version-table/check_lock.py src/hl-node/Cargo.lock`.
