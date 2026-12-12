# RE-002 · Rust OpenSSL error methods in node 115

The static comparison covers Linux x86-64 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
It reproduces **19 complete .text FDEs, 2,638 bytes** in foundation.
The earlier registry at commit `7f3e2974cc08230c6aeda35d3b9e5f7513f27092`
has six relocation-qualified records here (1,818 bytes). The remaining
13 records (820 bytes) have no intersection. An existing 159-byte numerical
formatter at 0x5d010f0 serves as a separate anchor with no additional credit.
New records give start and exclusive end. Upgrades give start and length
after checking the historical boundaries so the Wave 17 census can
distinguish an existing window from an additional claim. The log retains
the hashes before and after this representation change.

Six of the methods are consecutive. The independently laid-out tail at
`[0x5d01610,0x5d01bc0)` reproduces 1,410 code bytes and 46 linker alignment
bytes, SHA-256 `dcea5957415f10334abd35c05acaae2997b899024ff09cb57775c6b535f5b8a2`.
It ends at the start of the [Unicode width proof](../RE-002-node115-unicode-width-link/README.md).
All comparisons include every byte without masks. Neither node nor probe was run.

## Source and evidence

The probe uses openssl 0.10.73, native-tls 0.2.14, tikv-jemallocator 0.6.0
and Rust 1.95.0. Cargo pruned a copy of the prior
[sv1 lock](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock)
against this smaller manifest. The retained lock pins the result including
openssl-sys 0.9.118. The [Rust OpenSSL license](OPENSSL-LICENSE) and
[terms](LICENSE-APACHE) apply to upstream Rust OpenSSL material. The
[native-tls license](NATIVE-TLS-LICENSE-MIT) and upstream Rust MIT or
Apache-2.0 terms remain in force. The auxiliary Arch headers and libraries
were used only by the build. No package binaries are redistributed.

* The default fixture emits the OpenSSL formatting implementations, reference
  adapters and error methods. One alternate ThinLTO import budget exposes
  the nine-byte forwarding function for `&openssl::error::Error` and its vtable.
  The 205-byte vector formatter is the complete original
  [Wave 4](../RE-002-node115-thinlto-wave4-census/README.md) source body at
  file offset 678353. Its first codegen unit references a vtable in a second
  unit, whose Debug slot references a forwarding function in a third.
  [Source RELA output](sv1.json) records this chain. The second fixture
  reproduces the table, adapter and OpenSSL callee identity. The fresh
  fixtures emit different 512- and 198-byte vector variants. Neither was
  truncated, modified or substituted for the 205-byte body.
* The 664-byte source vtable group appears once in .data.rel.ro. An adjacent
  32-byte formatter table extends the interval to 0x64c75e0. All 58 pointer
  locations are checked against RELATIVE entries and FDE starts or nested
  Display tables. These slots independently select the two provide returns
  and two null source/cause methods despite their one- and three-byte
  lengths. The two cause slots share the first null implementation. Identical
  minimal bodies alone do not distinguish the original type or method name.
  Unlinked code surrounding relocation fields locates three other helpers
  uniquely inside this bounded interval. External GOT bindings use the
  authenticated sysroot census or a unique complete helper shape among GOT
  targets. The PadAdapter vtable requires three matching method pointers.
* A unique run of both OpenSSL literal groups places both copies of
  `ErrorStack`, plus `Io`, `Ssl`, `Error`, `cause` and `ErrorCode`. This and
  the vtable evidence support OpenSSL ErrorStack at 0x5d00fc0 and 0x5d01610
  and ErrorCode at 0x5d01860. Earlier wave-17 HTTP and h2 candidates shared
  an unlinked template. Rust core provides punctuation from two literal runs
  and the decimal table with adjacent punctuation. Three independent merged
  four-byte demangler words bracket a locality search with 1 KiB margins.
  Each of code, None and Some has just one aligned occurrence inside it.
  The std::io::Error TypeId is unique. Two OpenSSL TypeId values are absent,
  leaving the three FDEs at 0x5d00fa0, 0x5d01470 and 0x5d01480 unclaimed.
* The [verifier](rebuild.py) applies `S + A - P` to the 76 source fields.
  Shifting each destination independently by one fails the raw comparison.
  A one-bit corruption fails each of the four relocation-free methods. Each
  of the 80 controls has a retained hash. The compiler and linker supply all
  code, operand values and padding from source and placement evidence.
  Unrelated methods pointed to by a vtable remain separate questions.

## Reproduction

See [offline build and comparison output](offline.log) for the package
checksums, signature result, tool versions and final hashes. Paths are
abbreviated. With OpenSSL 4.1.1 headers, the unmodified pinned crate
[failed with three E0308 errors](openssl4-failure.log). Use the listed
signed Arch Linux 3.6.5 package instead. Run from the checkout with the
pinned crate archives cached, GNU as, Rust 1.95.0 and pyelftools 0.33.

```sh
p=research/work-items/RE-002-node115-openssl-error-link
d="$(mktemp -d)"
pkg=/var/cache/pacman/pkg/openssl-3.6.5-1-x86_64.pkg.tar.zst
echo "be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc  $pkg" | sha256sum -c -
gpg --batch --dearmor --output "$d/arch.gpg" /usr/share/pacman/keyrings/archlinux.gpg
gpgv --keyring "$d/arch.gpg" "$pkg.sig" "$pkg"
bsdtar -xf "$pkg" -C "$d" usr/include usr/lib
export OPENSSL_DIR="$d/usr" CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=6
git show 7f3e2974cc08230c6aeda35d3b9e5f7513f27092:research/byte-windows.json > "$d/base.json"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To inspect the historical Wave 4 source chain, use the sv1 build from the
[original reproduction](../RE-002-node115-thinlto-std-vendor-census/README.md)
and run `python3 -B "$p/witness.py" "$deps"` with its post-LTO release deps
directory. The retained export is bound to that original invocation.
Compiler-generated symbol names and indices may change with crate metadata.
The ordinary replay uses the authenticated Wave 4 body and export directly.

This evidence does not identify the historical Cargo graph, deployed
OpenSSL libraries, original build system, other application logic or
whole-ELF equivalence.
