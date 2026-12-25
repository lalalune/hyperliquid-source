#!/usr/bin/env bash
set -euo pipefail
src=$(cd "$1" && pwd)
dest=$PWD
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
for name in both read plain explicit;do
  d="$dest/$name"
  mkdir -p "$d"
  cp "$src"/{compile.sh,build_mode.rs,expose.rs,allocator.rs} "$d/"
  case "$name" in
    both) cat >>"$d/expose.rs" <<'RS'
#[unsafe(no_mangle)]
pub fn force_only() { let _ = base::build_mode::cached_arguments(); }
RS
;;
    plain) cat >>"$d/expose.rs" <<'RS'
static ONCE: std::sync::Once = std::sync::Once::new();
#[unsafe(no_mangle)]
pub fn force_only() { ONCE.call_once(|| { std::hint::black_box(1usize); }); }
RS
;;
    explicit) cat >>"$d/build_mode.rs" <<'RS'
#[inline(always)]
pub fn force_only() { let _ = LazyLock::force(&ARGUMENTS); }
RS
    cat >>"$d/expose.rs" <<'RS'
#[unsafe(no_mangle)]
pub fn force_only() { base::build_mode::force_only(); }
RS
;;
  esac
  bash "$d/compile.sh" "$d/probe"
  echo "$name"
  (cd "$d/probe";sha256sum libprobe.so;nm -C -S libprobe.so|grep -E 'build_mode::(argument_summary|ARGUMENTS)|::once::futex::Once>| force_only$| expose$|call_once_force.*LazyLock' |cut -c1-132)
done
