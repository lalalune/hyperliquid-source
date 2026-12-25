# RE-002 #3929 · jobserver and the RocksDB ioctl consumer

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository base `67e4c2e9fbab12b463dc5025c96ea566b0611673`.

**Finding.** None of eight direct imported ioctl sites has the Linux
FIONREAD request used by jobserver's Unix `Client::available`. The sole
direct call through the ioctl PLT belongs to a file identity routine shared
by two RocksDB classes. The two class-specific descriptor offsets and
their common destination give a positive consumer binding independent of
the build dependency.

## Build evidence

Under `src/node115-db`, the independent `rocksdb-checkpoint` patches and
lock connect librocksdb-sys 0.11.0+8.1.1 to cc 1.13.0 and jobserver
0.1.35 (MIT OR Apache-2.0). The sys crate requests cc's parallel feature
as a build dependency. Its source list includes env/io_posix.cc and its
build script compiles librocksdb.a. For multiple objects the parallel
runner acquires a token before spawning. Its inherited backend calls
`jobserver::Client::from_env`, extracts auth from configured child flags
and uses `try_acquire`. The separate availability query forwards to
`vendor/jobserver-0.1.35/src/unix.rs` and passes an uninitialized C int
output to ioctl on the read fd. That query is a candidate signature only.
The token path need never call it.

## Target observations and attribution

The scan resolves ioctl GLOB_DAT at 0x64e89d8 and JUMP_SLOT at
0x64ee218 via PLT 0x63f0b90. It searches .text for FF 15/25 to the
former and E8/E9 to the stub, then checks instruction boundaries from
the selected FDE starts and ESI assignment through each call. Five
requests are 0x5421, two are 0xc040ff0b and one is 0x80087601.
Linux x86-64 request numbering is assumed (FIONREAD 0x541b,
FIONBIO 0x5421, FS_IOC_GETVERSION 0x80087601).

Using the Itanium primary vtable convention, the RELATIVE entry at
each RTTI word leads through typeinfo+8 to a class name. The following
method slots are indexed from the address point one word after RTTI.

| Class | RTTI word | Slot VA (index) | Wrapper | fd in object |
|---|---|---|---|---|
| PosixRandomAccessFile | 0x64d0eb0 | 0x64d0ee0 (5) | 0x6021870 | +0x28 |
| PosixWritableFile | 0x64d1070 | 0x64d1120 (21) | 0x6021880 | +0x4c |

Each 12-byte wrapper replaces EDI with the descriptor, preserving RSI
and RDX (buffer and capacity under SysV), then jumps to 0x6021740.
The 289-byte FDE there tests capacity above 29, calls fstat via
0x63f1580, and at 0x60217bb passes the same fd and a zeroed stack
qword's address to ioctl. Either -1 result branches to the zero return.
On success the three shift-by-seven loops consume stat words at
rsp+0x10 and rsp+0x18 and the version at rsp+8, then subtract the
original output pointer. This matches the Linux
`PosixHelper::GetUniqueIdFromFile` device, inode and version varints
and both `GetUniqueId` forwarding methods in the vendored
`rocksdb/env/io_posix.cc`. Names and field meanings are source-based
inferences. No exact RocksDB release attribution follows.

The check assumes PC-relative signed 32-bit initial locations for the
selected .eh_frame records. The log hashes the entire unmasked ranges,
records source hashes and preserves selected raw instructions. It uses
no catalogue byte comparison. Register-indirect dispatch, other syscall
paths, dead code and the original build host remain unresolved. The
result neither establishes nor excludes target jobserver linkage.
No progress gate changes.

## Offline replay

From the repository root with Python 3.11+ (tested 3.12.14), Capstone
5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-002-node115-local23-jobserver-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The control replaces just the request immediate at instruction
0x60217ab in memory with FIONREAD. The same decoder reads 0x541b and
the file-version request check rejects it. The captured node was only
read as data.
