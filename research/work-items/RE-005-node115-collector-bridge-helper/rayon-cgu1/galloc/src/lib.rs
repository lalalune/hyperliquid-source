// SPDX-License-Identifier: MIT
// Global allocator in its own crate, so the main crate can use one codegen unit
// while the jemalloc dealloc path stays a separate ThinLTO module (as in the packet's 16-CGU build).
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
