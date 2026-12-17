# RE-010 #3924 · Vacant referral records

Action-dispatch, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2e7090ba8475049afbe701ede82c34b7a27a9418 predicted replies only.
src/node115-referral-code/index/vacant.rs now builds both deque arguments.

## Evidence

ELF VAs and readelf FDE bounds in offline.log. Wrapper 0x285c76e zeros r9
before calling through 0x64e6a38 to 0x3c193d0. The selected vacant path
uses separate copies via 0x6355830 and memcpy, first for the reverse key
at 0x3c196c7, then for the value at 0x3c19991. Both empty cases use 1.
The key passes through the +8 entry field at 0x3cc9f50. The inner quota
moves via rbx and r13 to +0x1d8. The 4 at +0x1b0 is consistent with
empty four-aligned history storage. The handler passes the address row
first at 0x3c19af8 and reverse row at 0x3c19b6e before success 0x1a2.

## Reproduce from root

Python 3.12.3, tool versions in offline.log, existing Cargo.lock.
The sibling replay helpers check the parent facts and use rustc -O
--edition=2021 for the independent Rust probe.

~~~sh
p=research/work-items/RE-010-node115-referral-code-source
for k in vacant-rows code-tree address-tree address-index code-index volume-tree volume-deque; do python3 "$p/$k/replay.py" | diff - "$p/$k/offline.log"; done
cargo test --locked --offline --manifest-path src/node115-referral-code/Cargo.toml --quiet
sha256sum -c "$p/address-index/MANIFEST.sha256"
sha256sum -c "$p/vacant-rows/MANIFEST.sha256"
~~~

## Results and limitations

404/404 pairs agreed with decoded MOV stores for lengths 0..100 and four
quotas, including u64::MAX. Synthetic copies and address entry supplied.
Four padding bytes per row zeroed on both sides, excluded from claims.
24 instruction mutations rejected. 14 tests passed including overlap,
null, overflow and length controls for snapshot inputs. All six earlier
logs reproduced before refreshing the live module hash. Static only.
No allocator, tree insertion, drop, compiled identity, masks or gate
claim. Next test both deque slot shifts with spare capacity.
