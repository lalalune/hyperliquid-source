// MIT. Independently authored typed control-root construction.
#![allow(non_upper_case_globals)]
#[repr(C)]
pub struct Node { named: u64, name: *const u8, count: usize, children: *const u8, handler: Option<unsafe extern "C" fn()> }
unsafe impl Sync for Node {}
#[repr(C)]
pub struct Indexed { named: u64, callback: unsafe extern "C" fn() }
impl Node {
 const fn leaf(name: *const u8, handler: unsafe extern "C" fn()) -> Self {
  Self { named: 1, name, count: 0, children: std::ptr::null(), handler: Some(handler) }
 }
 const fn named(name: *const u8, children: &'static [Node]) -> Self {
  Self { named: 1, name, count: children.len(), children: children.as_ptr().cast(), handler: None }
 }
 const fn indexed(name: *const u8, child: *const Indexed) -> Self {
  Self { named: 1, name, count: 1, children: child.cast(), handler: None }
 }
}
extern "C" {
 fn h_636c7b0();
 fn h_636e820();
 fn h_636ea30();
 fn h_636ec40();
 fn h_636ecd0();
 fn h_636ed60();
 fn h_636edf0();
 fn h_636ee80();
 fn h_636ef10();
 fn h_636efa0();
 fn h_636f1c0();
 fn h_636f3e0();
 fn h_636f600();
 fn h_636f7c0();
 fn h_636f9e0();
 fn h_636fc00();
 fn h_636fe20();
 fn h_6370040();
 fn h_6370260();
 fn h_6370480();
 fn h_6370690();
 fn h_6370720();
 fn h_6370940();
 fn h_6370b00();
 fn h_6370d10();
 fn h_6370f30();
 fn h_6371150();
 fn h_63711e0();
 fn h_6371400();
 fn h_6371620();
 fn h_6371840();
 fn h_63718d0();
 fn h_6371ae0();
 fn h_6371d00();
 fn h_6371f10();
 fn h_6372130();
 fn h_63721c0();
 fn h_6372250();
 fn h_6372470();
 fn h_6372630();
 fn h_63727f0();
 fn h_63729b0();
 fn h_6372bd0();
 fn h_6372df0();
 fn h_6373010();
 fn h_63731d0();
 fn h_6373390();
 fn h_63735a0();
 fn h_63737c0();
 fn h_6373850();
 fn h_6373a60();
 fn h_6373af0();
 fn h_6373b80();
 fn h_6373da0();
 fn h_6373e30();
 fn h_6374050();
 fn h_63740e0();
 fn h_6374170();
 fn h_6374200();
 fn h_6374290();
 fn h_63744b0();
 fn h_6374540();
 fn h_63745d0();
 fn h_63747e0();
 fn h_6377db0();
 fn h_6377dc0();
 fn h_6378080();
 fn h_6378090();
 fn h_63780a0();
 fn h_6378370();
 fn h_63783f0();
 fn h_6378470();
 fn h_63784f0();
 fn h_6378570();
 fn h_63785f0();
 fn h_6378670();
 fn h_63786f0();
 fn h_6378770();
 fn h_6386940();
 fn h_6386eb0();
 fn h_63a7fc0();
 static x_64da720: [Node; 7];
 static x_64daaa0: [Node; 11];
 static x_64dd960: [Node; 11];
 static x_64ddcc0: [Node; 13];
 static x_64de040: Indexed;
 static x_64de260: [Node; 3];
 static x_64def00: [Node; 9];
 static s_4376fd: [u8; 1];
}
#[no_mangle]
pub static s_43242d: [u8; 15] = *b"mutex_max_spin\0";
#[no_mangle]
pub static s_43243c: [u8; 5] = *b"junk\0";
#[no_mangle]
pub static s_432441: [u8; 26] = *b"lg_tcache_flush_large_div\0";
#[no_mangle]
pub static s_43245b: [u8; 19] = *b"oversize_threshold\0";
#[no_mangle]
pub static s_4333f1: [u8; 7] = *b"retain\0";
#[no_mangle]
pub static s_4333f8: [u8; 18] = *b"hpa_sec_max_alloc\0";
#[no_mangle]
pub static s_43342d: [u8; 28] = *b"experimental_infallible_new\0";
#[no_mangle]
pub static s_433449: [u8; 6] = *b"debug\0";
#[no_mangle]
pub static s_4343ad: [u8; 15] = *b"dirty_decay_ms\0";
#[no_mangle]
pub static s_4343bc: [u8; 15] = *b"stats_interval\0";
#[no_mangle]
pub static s_4343cb: [u8; 24] = *b"tcache_nslots_small_min\0";
#[no_mangle]
pub static s_4343e3: [u8; 5] = *b"prof\0";
#[no_mangle]
pub static s_434404: [u8; 4] = *b"thp\0";
#[no_mangle]
pub static s_435405: [u8; 11] = *b"prof_stats\0";
#[no_mangle]
pub static s_435478: [u8; 8] = *b"xmalloc\0";
#[no_mangle]
pub static s_435480: [u8; 18] = *b"opt_safety_checks\0";
#[no_mangle]
pub static s_4363e1: [u8; 12] = *b"stats_print\0";
#[no_mangle]
pub static s_4363ed: [u8; 21] = *b"prof_time_resolution\0";
#[no_mangle]
pub static s_436402: [u8; 20] = *b"tcache_nslots_large\0";
#[no_mangle]
pub static s_436416: [u8; 7] = *b"arenas\0";
#[no_mangle]
pub static s_436451: [u8; 15] = *b"prof_libunwind\0";
#[no_mangle]
pub static s_4375af: [u8; 14] = *b"trust_madvise\0";
#[no_mangle]
pub static s_4375bd: [u8; 23] = *b"max_background_threads\0";
#[no_mangle]
pub static s_4385d9: [u8; 13] = *b"metadata_thp\0";
#[no_mangle]
pub static s_4385e6: [u8; 20] = *b"hpa_hugify_delay_ms\0";
#[no_mangle]
pub static s_438609: [u8; 4] = *b"hpa\0";
#[no_mangle]
pub static s_4396db: [u8; 10] = *b"prof_leak\0";
#[no_mangle]
pub static s_4396e9: [u8; 13] = *b"experimental\0";
#[no_mangle]
pub static s_439745: [u8; 10] = *b"lazy_lock\0";
#[no_mangle]
pub static s_43a7ea: [u8; 6] = *b"arena\0";
#[no_mangle]
pub static s_43c8df: [u8; 7] = *b"tcache\0";
#[no_mangle]
pub static s_43c8e6: [u8; 11] = *b"prof_accum\0";
#[no_mangle]
pub static s_43d989: [u8; 21] = *b"lg_tcache_nslots_mul\0";
#[no_mangle]
pub static s_43d99e: [u8; 18] = *b"hpa_sec_max_bytes\0";
#[no_mangle]
pub static s_43d9b0: [u8; 25] = *b"hpa_sec_batch_fill_extra\0";
#[no_mangle]
pub static s_43e9a0: [u8; 21] = *b"tcache_gc_incr_bytes\0";
#[no_mangle]
pub static s_43fc86: [u8; 13] = *b"confirm_conf\0";
#[no_mangle]
pub static s_43fc93: [u8; 22] = *b"tcache_gc_delay_bytes\0";
#[no_mangle]
pub static s_43fca9: [u8; 6] = *b"epoch\0";
#[no_mangle]
pub static s_43fce3: [u8; 16] = *b"cache_oblivious\0";
#[no_mangle]
pub static s_440be9: [u8; 11] = *b"prof_gdump\0";
#[no_mangle]
pub static s_440bf4: [u8; 13] = *b"zero_realloc\0";
#[no_mangle]
pub static s_440c10: [u8; 8] = *b"version\0";
#[no_mangle]
pub static s_440c38: [u8; 17] = *b"lg_san_uaf_align\0";
#[no_mangle]
pub static s_441d40: [u8; 22] = *b"prof_recent_alloc_max\0";
#[no_mangle]
pub static s_442b60: [u8; 6] = *b"abort\0";
#[no_mangle]
pub static s_442b66: [u8; 11] = *b"abort_conf\0";
#[no_mangle]
pub static s_443a27: [u8; 11] = *b"tcache_max\0";
#[no_mangle]
pub static s_443a32: [u8; 19] = *b"hpa_slab_max_alloc\0";
#[no_mangle]
pub static s_443a45: [u8; 26] = *b"hpa_min_purge_interval_ms\0";
#[no_mangle]
pub static s_444890: [u8; 12] = *b"prof_prefix\0";
#[no_mangle]
pub static s_445622: [u8; 5] = *b"zero\0";
#[no_mangle]
pub static s_4467c0: [u8; 18] = *b"background_thread\0";
#[no_mangle]
pub static s_44792b: [u8; 25] = *b"lg_extent_max_active_fit\0";
#[no_mangle]
pub static s_447944: [u8; 27] = *b"hpa_hugification_threshold\0";
#[no_mangle]
pub static s_44795f: [u8; 17] = *b"lg_prof_interval\0";
#[no_mangle]
pub static s_44799b: [u8; 12] = *b"malloc_conf\0";
#[no_mangle]
pub static s_44869a: [u8; 6] = *b"stats\0";
#[no_mangle]
pub static s_44899f: [u8; 13] = *b"percpu_arena\0";
#[no_mangle]
pub static s_4489ac: [u8; 11] = *b"prof_final\0";
#[no_mangle]
pub static s_4498c8: [u8; 4] = *b"dss\0";
#[no_mangle]
pub static s_4498cc: [u8; 21] = *b"prof_sys_thread_name\0";
#[no_mangle]
pub static s_44a68d: [u8; 20] = *b"stats_interval_opts\0";
#[no_mangle]
pub static s_44a6a1: [u8; 16] = *b"hpa_sec_nshards\0";
#[no_mangle]
pub static s_44a6b1: [u8; 12] = *b"prof_active\0";
#[no_mangle]
pub static s_44a6bd: [u8; 15] = *b"lg_prof_sample\0";
#[no_mangle]
pub static s_44a70a: [u8; 7] = *b"utrace\0";
#[no_mangle]
pub static s_44b5a2: [u8; 17] = *b"stats_print_opts\0";
#[no_mangle]
pub static s_44b5b3: [u8; 15] = *b"hpa_dirty_mult\0";
#[no_mangle]
pub static s_44c478: [u8; 26] = *b"hpa_sec_bytes_after_flush\0";
#[no_mangle]
pub static s_44c492: [u8; 24] = *b"prof_thread_active_init\0";
#[no_mangle]
pub static s_44c4aa: [u8; 16] = *b"prof_leak_error\0";
#[no_mangle]
pub static s_44c4f6: [u8; 12] = *b"prof_libgcc\0";
#[no_mangle]
pub static s_44e197: [u8; 24] = *b"tcache_nslots_small_max\0";
#[no_mangle]
pub static s_44e1af: [u8; 4] = *b"opt\0";
#[no_mangle]
pub static s_44ef22: [u8; 15] = *b"muzzy_decay_ms\0";
#[no_mangle]
pub static s_44ef31: [u8; 26] = *b"lg_tcache_flush_small_div\0";
#[no_mangle]
pub static s_44ef65: [u8; 7] = *b"config\0";
#[no_mangle]
pub static s_44efab: [u8; 5] = *b"fill\0";
#[no_mangle]
pub static s_45002c: [u8; 8] = *b"narenas\0";
#[no_mangle]
pub static s_450034: [u8; 7] = *b"thread\0";
#[no_mangle]
pub static n_64da4c0: [Node; 1] = unsafe { [
 Node::named(s_4376fd.as_ptr(), &n_64da500),
] };
#[no_mangle]
pub static n_64da500: [Node; 13] = unsafe { [
 Node::leaf(s_440c10.as_ptr(), h_636e820),
 Node::leaf(s_43fca9.as_ptr(), h_63a7fc0),
 Node::leaf(s_4467c0.as_ptr(), h_6386940),
 Node::leaf(s_4375bd.as_ptr(), h_6386eb0),
 Node::named(s_450034.as_ptr(), &x_64def00),
 Node::named(s_44ef65.as_ptr(), &n_64ded20),
 Node::named(s_44e1af.as_ptr(), &n_64de2e0),
 Node::named(s_43c8df.as_ptr(), &x_64de260),
 Node::indexed(s_43a7ea.as_ptr(), &x_64de040),
 Node::named(s_436416.as_ptr(), &x_64ddcc0),
 Node::named(s_4343e3.as_ptr(), &x_64dd960),
 Node::named(s_44869a.as_ptr(), &x_64daaa0),
 Node::named(s_4396e9.as_ptr(), &x_64da720),
] };
#[no_mangle]
pub static n_64ded20: [Node; 12] = [
 Node::leaf(s_43fce3.as_ptr(), h_63784f0),
 Node::leaf(s_433449.as_ptr(), h_6378570),
 Node::leaf(s_44efab.as_ptr(), h_6378470),
 Node::leaf(s_439745.as_ptr(), h_63786f0),
 Node::leaf(s_44799b.as_ptr(), h_636ea30),
 Node::leaf(s_435480.as_ptr(), h_63785f0),
 Node::leaf(s_4343e3.as_ptr(), h_63783f0),
 Node::leaf(s_44c4f6.as_ptr(), h_6378670),
 Node::leaf(s_436451.as_ptr(), h_63780a0),
 Node::leaf(s_44869a.as_ptr(), h_6377dc0),
 Node::leaf(s_44a70a.as_ptr(), h_6378370),
 Node::leaf(s_435478.as_ptr(), h_6378770),
];
#[no_mangle]
pub static n_64de2e0: [Node; 65] = [
 Node::leaf(s_442b60.as_ptr(), h_636ec40),
 Node::leaf(s_442b66.as_ptr(), h_636ecd0),
 Node::leaf(s_43fce3.as_ptr(), h_636ed60),
 Node::leaf(s_4375af.as_ptr(), h_636edf0),
 Node::leaf(s_43fc86.as_ptr(), h_636ee80),
 Node::leaf(s_438609.as_ptr(), h_636ef10),
 Node::leaf(s_443a32.as_ptr(), h_636f7c0),
 Node::leaf(s_447944.as_ptr(), h_636efa0),
 Node::leaf(s_4385e6.as_ptr(), h_636f1c0),
 Node::leaf(s_443a45.as_ptr(), h_636f3e0),
 Node::leaf(s_44b5b3.as_ptr(), h_636f600),
 Node::leaf(s_44a6a1.as_ptr(), h_636f9e0),
 Node::leaf(s_4333f8.as_ptr(), h_636fc00),
 Node::leaf(s_43d99e.as_ptr(), h_636fe20),
 Node::leaf(s_44c478.as_ptr(), h_6370040),
 Node::leaf(s_43d9b0.as_ptr(), h_6370260),
 Node::leaf(s_4385d9.as_ptr(), h_6370480),
 Node::leaf(s_4333f1.as_ptr(), h_6370690),
 Node::leaf(s_4498c8.as_ptr(), h_6370720),
 Node::leaf(s_45002c.as_ptr(), h_6370940),
 Node::leaf(s_44899f.as_ptr(), h_6370b00),
 Node::leaf(s_43245b.as_ptr(), h_6370f30),
 Node::leaf(s_43242d.as_ptr(), h_6370d10),
 Node::leaf(s_4467c0.as_ptr(), h_6371150),
 Node::leaf(s_4375bd.as_ptr(), h_63711e0),
 Node::leaf(s_4343ad.as_ptr(), h_6371400),
 Node::leaf(s_44ef22.as_ptr(), h_6371620),
 Node::leaf(s_4363e1.as_ptr(), h_6371840),
 Node::leaf(s_44b5a2.as_ptr(), h_63718d0),
 Node::leaf(s_4343bc.as_ptr(), h_6371ae0),
 Node::leaf(s_44a68d.as_ptr(), h_6371d00),
 Node::leaf(s_43243c.as_ptr(), h_6371f10),
 Node::leaf(s_445622.as_ptr(), h_6372130),
 Node::leaf(s_44a70a.as_ptr(), h_636c7b0),
 Node::leaf(s_435478.as_ptr(), h_6378090),
 Node::leaf(s_43342d.as_ptr(), h_6377db0),
 Node::leaf(s_43c8df.as_ptr(), h_63721c0),
 Node::leaf(s_443a27.as_ptr(), h_6372250),
 Node::leaf(s_4343cb.as_ptr(), h_6372470),
 Node::leaf(s_44e197.as_ptr(), h_6372630),
 Node::leaf(s_436402.as_ptr(), h_63727f0),
 Node::leaf(s_43d989.as_ptr(), h_63729b0),
 Node::leaf(s_43e9a0.as_ptr(), h_6372bd0),
 Node::leaf(s_43fc93.as_ptr(), h_6372df0),
 Node::leaf(s_44ef31.as_ptr(), h_6373010),
 Node::leaf(s_432441.as_ptr(), h_63731d0),
 Node::leaf(s_434404.as_ptr(), h_6373390),
 Node::leaf(s_44792b.as_ptr(), h_63735a0),
 Node::leaf(s_4343e3.as_ptr(), h_63737c0),
 Node::leaf(s_444890.as_ptr(), h_6373850),
 Node::leaf(s_44a6b1.as_ptr(), h_6373a60),
 Node::leaf(s_44c492.as_ptr(), h_6373af0),
 Node::leaf(s_44a6bd.as_ptr(), h_6373b80),
 Node::leaf(s_44795f.as_ptr(), h_6373e30),
 Node::leaf(s_440be9.as_ptr(), h_6374050),
 Node::leaf(s_4489ac.as_ptr(), h_63740e0),
 Node::leaf(s_4396db.as_ptr(), h_6374170),
 Node::leaf(s_44c4aa.as_ptr(), h_6374200),
 Node::leaf(s_43c8e6.as_ptr(), h_6373da0),
 Node::leaf(s_441d40.as_ptr(), h_6374290),
 Node::leaf(s_435405.as_ptr(), h_63744b0),
 Node::leaf(s_4498cc.as_ptr(), h_6374540),
 Node::leaf(s_4363ed.as_ptr(), h_63745d0),
 Node::leaf(s_440c38.as_ptr(), h_6378080),
 Node::leaf(s_440bf4.as_ptr(), h_63747e0),
];
