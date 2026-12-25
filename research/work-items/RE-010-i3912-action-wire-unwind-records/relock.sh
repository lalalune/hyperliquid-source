# sourced: relock.sh PACKET. Copy the harness to $O/h and lock it again with what the local registry has (cc and libc of the lock file are
# not there). They belong to the jemalloc C library and its build script; the difference is printed.
mkdir -p $O; cp -R $W/$1/harness $O/h; mv $O/h/Cargo.lock $O/lock.old
cargo generate-lockfile --offline --manifest-path $O/h/Cargo.toml
diff $O/lock.old $O/h/Cargo.lock
