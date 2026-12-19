//! RE-012 probe (MIT): the LazyLock initialiser at node 115 0x5b09ce0. Its only reference is the
//! R_X86_64_RELATIVE slot 0x64fdf90, the init function pointer stored in the data of a
//! LazyLock<Vec<(Ipv4Addr, Ipv4Addr)>> static whose Once word is 0x64fdfa8; the firewall code at
//! 0x4d566f0 and 0x4d56a00 reads its pointer (0x64fdf98) and length (0x64fdfa0). The eight address
//! pairs are the constants stored by #115 (bytes in memory order): private 172.31.0.0/16 address,
//! then public address. The static's name is invented. The allocator forwards like
//! tikv-jemallocator; the jemalloc symbols stay unresolved and nothing is executed.
use std::net::Ipv4Addr;
use std::sync::LazyLock;
pub static PRIVATE_TO_PUBLIC: LazyLock<Vec<(Ipv4Addr, Ipv4Addr)>> = LazyLock::new(|| {
    vec![
        (Ipv4Addr::new(172, 31, 8, 148), Ipv4Addr::new(43, 206, 47, 239)),
        (Ipv4Addr::new(172, 31, 8, 11), Ipv4Addr::new(3, 115, 82, 128)),
        (Ipv4Addr::new(172, 31, 0, 143), Ipv4Addr::new(54, 250, 198, 159)),
        (Ipv4Addr::new(172, 31, 5, 30), Ipv4Addr::new(54, 64, 115, 135)),
        (Ipv4Addr::new(172, 31, 3, 250), Ipv4Addr::new(18, 177, 47, 248)),
        (Ipv4Addr::new(172, 31, 1, 142), Ipv4Addr::new(18, 182, 46, 12)),
        (Ipv4Addr::new(172, 31, 14, 167), Ipv4Addr::new(43, 206, 157, 116)),
        (Ipv4Addr::new(172, 31, 12, 35), Ipv4Addr::new(43, 207, 136, 220)),
    ]
});
#[unsafe(no_mangle)]
pub fn zz(ip: Ipv4Addr) -> Option<Ipv4Addr> {
    PRIVATE_TO_PUBLIC.iter().find(|(a, _)| *a == ip).map(|(_, b)| *b)
}
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
}
pub struct Je;
unsafe impl GlobalAlloc for Je {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = layout_to_flags(l.align(), l.size());
        unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), layout_to_flags(l.align(), l.size())) }
    }
}
#[global_allocator]
static A: Je = Je;

