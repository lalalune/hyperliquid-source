# RE-002 #3909 · How does the constants fallback unwind into LazyLock?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component constants. All addresses are linked ELF VAs.

## Evidence

[Before](before.log), the two fallback unwrap calls shared a target.
[Config path](../RE-015-config-path-115/) recorded landing addresses
but left action chains open. The catalogue already identifies the
by-reference io::Error drop. [After](offline.log), matching the RCX
descriptors to the cleanup calls separates two failures and a nested
exception. See the [Once dispatch trace](../RE-002-node115-constants-once-dispatch/README.md). The replay reads
the ELF directly and assumes the initial cell and table from the
0x1568d80 accessor, including the +0x20 callback slot.

* On read failure (NEG overflow at 0x1774019), the word at rsp+0x30
  is copied to rsp+0x10. The unwrap at 0x177408a receives this address
  and descriptor 0x6411298. Its relocated drop slot and the direct
  call at 0x17740d3 from pad 0x17740cb independently select 0x1774cf0
  on that same address. This supports an eight-byte io::Error.
* Classifier result 79 takes 0x177403e to 0x1774092. Descriptor
  0x6411278 has no drop, size zero, alignment one and a formatter
  forwarding the 15 bytes VariantNotFound. The 0x17740b1 unwrap
  lands at 0x17740e0 and releases the name buffer only for nonzero
  RBX. Both paths can resume at 0x17740f9.
* Only low tag 1 in the error word reaches the optional dynamic
  destructor at 0x1774d31. If it unwinds, 0x1774d7a conditionally
  releases the payload for nonzero vtable size, releases the 24-byte
  wrapper at word minus one, then resumes at 0x1774dbc. The caller's
  action 1 resolves to signed filter -1 and link 0 at 0x19ea42.
  Its pad 0x17740da calls 0x1680cab, which references “panic in a
  destructor during cleanup”. This is a separate failure boundary.
  We do not assume that this second exception reaches Once.

For an ordinary propagating unwrap panic, both parser calls have
explicit zero pads. The wrapper, reader and initializer then have
cleanup-only entries for scratch, input/path and code/directory/home
respectively. Their resume calls bypass the normal tag fallback to
33. The callback has no LSDA. The Once call itself lies in
[0x5c87e38,0x5c87e47), selecting 0x5c87f3c, which exchanges 2 into
the guard. On a later successful force acquisition of state 2,
[Once](../RE-012-once-futex-publish-115/) sets RSI+4 to one. With
a fresh nonnull capture, 0x1774c0b branches to 0x1774c50 before
the initializer call or publication. That diagnostic can unwind
through the same Once pad again. This explains persistent poison
conditional on unwinding and continued access.

## Offline replay

Baseline in before.log. Python 3.12.3 and GNU binutils 2.42.
Raw hex in offline.log accompanies manual instruction review
(`objdump -d -Mintel --start-address=0x1773fd0 --stop-address=0x17740fe artifacts/node/115/hl-node`,
likewise for the listed frame ranges). From the repository root:

```sh
set -e
p=research/work-items/RE-002-node115-constants-poison-unwind
w=work/3909/poison
mkdir -p "$w"
git rev-parse HEAD > "$w/before.log"
grep 'failure_panic' research/work-items/RE-015-static-config-path-115/calls.tsv | grep '^missing_name_reader' >> "$w/before.log"
grep -B4 -A1 '"landing_va": "0x17740da"' research/work-items/RE-015-config-path-115/exceptions.json >> "$w/before.log"
tail -n+2 "$w/before.log" | diff - <(tail -n+2 "$p/before.log")
python3 -B "$p/check.py" > "$w/plain.log"
python3 -OB "$p/check.py" > "$w/optimized.log"
cmp "$w/plain.log" "$w/optimized.log"
cmp "$w/plain.log" "$p/offline.log"
python3 -B -m unittest tests.test_constants_thinlto_byte_matches_115 tests.test_re015_static_config_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

12 selected call edges, eight rejected in-memory corruptions, identical
logs and 23 passing tests. Static only. No build, masks, ownership,
equivalence or gate claim. Dynamic destructor identity, personality
decisions and runtime reachability remain open. Next trace which
file-reader errors can actually supply low tag 1.
