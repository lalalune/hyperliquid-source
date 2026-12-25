#!/bin/bash
# Which library comes first in DT_NEEDED? Links eight small programs with rustc 1.95.0; needs libssl.so and libstdc++.so.
#   bash probe.sh EMPTY_DIRECTORY > probe.log
set -e
cd "$1"
R="rustc +1.95.0 --edition 2021"
lib() { echo "$2" > "$1.rs"; $R --crate-type lib -L . $3 "$1.rs"; }
lib cxx '#[link(name="stdc++")] unsafe extern "C" { fn _ZSt9terminatev(); } pub fn f() { if std::env::args().count() > 9 { unsafe { _ZSt9terminatev() } } }'
lib tls '#[link(name="ssl")] #[link(name="crypto")] unsafe extern "C" { fn SSL_new(); fn BN_new(); } pub fn f() { if std::env::args().count() > 9 { unsafe { SSL_new(); BN_new() } } }'
E="--extern cxx --extern tls"
lib db 'pub fn f() { cxx::f() }' "$E"
lib http 'pub fn f() { tls::f() }' "$E"
lib db_http 'pub fn f() { cxx::f(); tls::f() }' "$E"
lib http_db 'pub fn f() { tls::f(); cxx::f() }' "$E"
run() {
    echo "$2" > m.rs
    $R -L . $3 -o m m.rs
    echo "$1: $(readelf -d m | sed -n 's/.*library: \[\(.*\)\]/\1/p' | xargs)"
}
run 'code names db, then http' 'fn main() { db::f(); http::f() }' '--extern db --extern http'
run 'code names http, then db' 'fn main() { http::f(); db::f() }' '--extern db --extern http'
run 'code names db, then http; --extern swapped' 'fn main() { db::f(); http::f() }' '--extern http --extern db'
run 'code names http, then db; --extern swapped' 'fn main() { http::f(); db::f() }' '--extern http --extern db'
run 'code names http, then db; use names db, then http' 'use db::f as a; use http::f as b; fn main() { b(); a() }' '--extern db --extern http'
run 'code names db, then http; extern crate http' 'extern crate http as _; fn main() { db::f(); http::f() }' '--extern db --extern http'
run 'one crate in between, db first' 'fn main() { db_http::f() }' '--extern db_http'
run 'one crate in between, http first' 'fn main() { http_db::f() }' '--extern http_db'
