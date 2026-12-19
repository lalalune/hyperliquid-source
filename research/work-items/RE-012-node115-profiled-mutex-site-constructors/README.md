# RE-012 #3911 · Profiled mutexes named after their construction site (0x5ab20d0, 0x5ab1ce0)

Transport (net_utils profiled mutex, instantiated by consensus), Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. ELF VAs, exclusive ends.
Static analysis and compilation only; neither the node nor the probe is run.

## Result

Two complete .text FDEs, newly registered in fp-transport.json, both equal outside the relocation
fields of the compiled bodies, with equal CFI and equal LSDA call-site tables (11 ranges each):

| FDE | Bytes | Raw equal | Equal outside fields | Fields | Caller (RE-001-node115-rpc-location-copy-handoff) |
| --- | ---: | ---: | ---: | ---: | --- |
| 0x5ab20d0..0x5ab24f6 | 1,062 | 973 | 950/950 | 28 | node/consensus/rpc.rs:101 |
| 0x5ab1ce0..0x5ab20c6 | 998 | 909 | 886/886 | 28 | node/consensus/rpc.rs:102 |

Every field binds one to one to its node referent: the name formatter 0x1508b00, LockId::new 0x154c700,
format_inner, the String Display adapter 0x59dbfb0, the template profiled_mutex/{}/acquire_all
(0x438af2, bytes compared), the threshold 1.0 (0x4592b0, bytes compared), the observer constructor
0x1548bb0, the allocator, memcpy, the observer drop 0x5a50170, the LockId drop 0x15516f0, the value
drops 0x5a404e0 and 0x5a44620, _Unwind_Resume and panic_in_cleanup. The installed closure vtables
0x64baf48 and 0x64baf18 have size 24 and alignment 8 in node and probe; in the node both list the
shim 0x5a35410 and the body 0x5ab2500 (call_mut and call), in the probe the shim and body of the
compiled closure. Two builds in fresh directories give the same records.

0x5ab1ce0 is on the abci-p03 part list. It is the second instance of the same generic and is
registered here with the first.

## Observations

- Both functions take (sret, &value, &Location). They copy file and line of the Location (20 bytes)
  and pass them to 0x1508b00, which formats {}:{} into a String (string.rs:2916 Display panic).
  The String is moved, cloned for LockId::new together with the same Location, and formatted into
  profiled_mutex/{}/acquire_all for the acquire observer (Some(0.8), flag +0x25c). The name moves into
  a 24-byte closure capture. Layout of the result: +0 Mutex<T> (T is 0x50 bytes at +8), +0x58 LockId,
  +0x80 the boxed compute closure, +0x90 Mutex<Observer>, +0x2f8 Mutex<table>, +0x320 the enable byte.
- 0x5ab20d0 copies the value to its frame before it calls 0x1508b00; 0x5ab1ce0 does not. On unwind
  0x5ab20d0 passes the value to 0x5a404e0 and 0x5ab1ce0 passes it to 0x5a44620.

## Source

- profiled_mutex.rs is appended to the ip_semaphore module of RE-012-node115-ip-semaphore-constructor:
  ProfiledMutex<T> { state: Mutex<T>, lock: LockSite, profile: Profile } and

      pub fn new(value: T) -> Self { Self::named(value, site_name(code_location(Location::caller()))) }
      fn named(value: T, name: impl Into<String>) -> Self { ... }   (body as PerIp::new, Mutex::new(value))

  both track_caller. Profile, LockSite, the observer layout and the closure are the ones of that packet.
- site_name.rs adds the stand-in node115_site_name to the observer-layout crate, so the call goes
  through a GOT slot as in the node. Its body is not compared.
- main.rs instantiates new for two 0x50-byte stand-ins: Value50 with an opaque Drop impl and Value50b
  (Vec<String>, BTreeMap<String, Vec<u64>>, Vec<Vec<String>>, u64), whose drop glue is out of line and
  has a second user, so the cleanup calls drop_in_place::<T> on the value inside the mutex.

## Inferences and limits

- The two node values are not reconstructed: the stand-ins fix only size, how they are dropped and
  where. Which value 0x5a404e0 and 0x5a44620 drop is open; their bodies are not compared.
- The by-value delegation (new calling named) explains the early value copy and the move of the
  formatted name; the control without it (profiled_mutex_direct.rs) compiles both instances to 960 bytes
  and is rejected. Other source shapes that produce the same bytes are not excluded.
- The 0x50-byte Value50b first had smaller drop glue (scratch builds, not logged): the glue was then
  inlined into the Mutex drop and the cleanup passed the mutex (+0x30) instead of the value (+0x38).
- The closure windows 0x5ab2500 and 0x5a35410 (RE-012-node115-compute-closure-twin, already registered)
  were labelled as an IpSemaphore closure. The vtables above show they belong to these two
  constructors; their labels in fp-transport.json are corrected. Their bytes and credit are unchanged.
- Unwind is checked as far as compare.py does (CFI and LSDA call sites). No gate changes.

## Reproduce

    bash build.sh DIR1; bash build.sh DIR2      fresh directories (rustc 1.95.0, offline, locked)
    python3 -B compare.py DIR1 DIR2             compare both links (--write, --register)
    python3 -B compare.py                       replay records.json and the controls without building

offline.log holds the output of these commands.
