// SPDX-License-Identifier: MIT
// Supply the shared projection's allocator, State and other reserve users.
// Only the 24-byte value layout matters here. No process arguments are read.
static MODE: LazyLock<String> = LazyLock::new(String::new);

#[unsafe(no_mangle)]
pub fn restore(s: &mut State) {
    let active: BTreeSet<_> = s.profiles.values().map(|v| v.signer).collect();
    let stale: Vec<_> = s
        .jailed
        .iter()
        .copied()
        .filter(|k| !active.contains(k) && s.retired.get(k).is_none())
        .collect();
    let count = stale.len();
    if count != 0 {
        LazyLock::force(&MODE);
    }
    // SAFETY: The local vector is immutable and unshared. Neither the
    // initializer nor the wait path receives any reference to this vector.
    // Expose the invariant across the acquire for the compiler experiment.
    unsafe { std::hint::assert_unchecked(stale.len() == count) };
    for key in stale {
        s.jailed.remove(&key);
    }
}
