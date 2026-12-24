RE-004 | Exchange lending-health helpers 0x2a8a360 and 0x2a8a000 (partial: source shape localized, no window registered)

Component exchange (owner table RE-001-node115-function-owners: lead, component:exchange, for both), Linux x86-64
node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the probe
is compiled, never run, and the node is read as bytes. Nothing is registered by this packet.

Targets: 0x2a8a360..0x2a8a5f2 (658 B, callers 0x2a89361, 0x2be7bb6, 0x2c31f45) and 0x2a8a000..0x2a8a353 (851 B,
callers 0x2a89447, 0x2be7d18, 0x2c32449). The work allocation labels them "l1/dex_registry pdi -> clearinghouse
lookup"; they are not. Both call the lending position summary 0x2bbc750 (RE-004-bole-summary-115, assets).

Observed (disassembly):
- Both copy the 20-byte user (rdx resp. rsi) to the stack and pass its address with state+0x670 to a GOT function
  (by-value 20-byte argument), which returns a pointer P to a per-user record. No null check follows.
- 0x2a8a360 clones the record: the 24 bytes at P+0x20 first, then the 32-byte map at P+0: first word i64::MIN
  selects a B-tree (empty when length P+0x18 is 0, else clone_subtree 0x2465020; a null root panics through a GOT
  call), any other first word is a ring cloned by 0x24f1660. It then calls 0x2bbc750(out, clone, state+0x6c8,
  state+0x90, r8=0). Result byte 0 is the tag (0 = Ok), byte 1 the error, bytes 8..0x38 six words.
  Error: writes i64::MIN+1 to out+0 and the error byte to out+8, then frees the clone (ring: 40-byte rows; tree:
  IntoIter loop over dying_next 0x2444fa0). Ok: passes a copy of the six words and the original user pointer to a
  second GOT function, writes the clone (0x38 bytes) to out and the returned word to out+0x38. RAX = out.
- 0x2a8a000 takes (state, user pointer, a 32-byte map by value in rdx, i64 limit in rcx) and returns one byte. It
  calls 0x2bbc750 on P itself (no clone). Error: returns the error byte. Ok: the same second GOT function gives h;
  if h < 0 and h < limit and the user is not 0xbb repeated 20 times (constants at 0x4518f0 and 0x455800), it
  searches the B-tree set at state+0xb78 (20-byte keys, memcmp through GOT) and inserts the user through
  VacantEntry::insert 0x26dc590 when absent. Every exit frees the by-value map and returns 0x11.

Inferred source shape (probe/src/main.rs; types and stubs in probe/ext are stand-ins sized from the offsets above):
    Lend { extra: [u64; 3], pos: L1Map<u64, Row32> }   derive(Clone); L1Map is a derive(Clone) newtype
                                                       around enum { Deque(VecDeque<(K,V)>), Map(BTreeMap) }
    Error: 17-variant u8 enum (Ok(()) = 0x11); summary(pos, reserves, meta, None) -> Result<[u64; 6], Error>
    lending_health:    let lend = st.users.get(user).clone();
                       match summary(lend.pos, ..) { Ok(sums) => { let health = health(sums, user); Ok(Out { lend, health }) }
                                                     Err(e) => Err(e) }
    flag_if_unhealthy: match summary(st.users.get(user).pos, ..) {
                           Ok(sums) => { let h = health(sums, user);
                                         if h < 0 && h < limit && user != Address([0xbb; 20]) { st.flagged.insert(user); } }
                           Err(e) => return Err(e) }
                       Ok(())   (the by-value map argument is unused)
The probe also has build devices that are not claims about the node: a second summary caller with Some(k), a
never-inlined BTreeMap<u64, Row>::into_iter().collect() (makes rustc inline the map drop as 115 does), and both
functions have their address taken (keeps the sret pointer in RAX).

Result (offline.log, compare.py 16 8 64; same at all three unit counts):
- lending_health: 658 B against 658 B, 141/141 instructions, 10 bytes differ outside relocations. The only
  difference is the frame: 115 reserves 0x110 bytes and passes the six-word copy from [rsp+0xe0] (stored in
  ascending order); the probe reserves 0xf0 and uses [rsp+0xc0]. Not a match.
- flag_if_unhealthy: 851 B against 851 B, 195/200 instructions, 640 bytes differ (layout shift). Remaining
  differences: frame 0xf8 against 0xd8 (115 reuses the key slot at rsp for the summary result), tag test
  cmp 1/jne against cmp 0/je, and 115 duplicates the map-drop tail on the 0xbb path. Not a match.
Variants tried for lending_health in the author scratch (not evidence, listed so they are not repeated):
question-mark form, Ok-arm field order, Sums as struct/tuple/non-Copy, Sums by reference, method form, extra as
tuple/newtype/separate fields, manual Clone with and without inline, enum variant order, codegen-units 1-64.
Without the L1Map newtype the best was 654 B (ratio 0.929).

Next step: find what gives lending_health its extra 0x20-byte frame object (the probe IR has allocas for two
24-byte copies of extra; one may survive as a dead slot in 115), then apply the same to flag_if_unhealthy.

Reproduce: python3 compare.py 16 8 64 (cargo +1.95.0, crates from probe/Cargo.lock offline; set PROBE_TARGET to
keep the build directory).
