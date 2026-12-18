// SPDX-License-Identifier: MIT
// Retain the real method; this executable is inspected, never executed.
fn main() {
    std::hint::black_box(exchange::orchestrator::Exchange::disable_dex as usize);
}
