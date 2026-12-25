//! The unfinished EVM route keeps its rolling writer in a three-form slot (0x3d09a90).
//! Each module is its own codegen unit.

pub mod routes {
    use base::records::Writer;
    use std::hint::black_box;

    /// Stand-in for the route writer slot. The release tests the leading word for a
    /// negative value, so the writer shares its niche with at least two empty forms.
    /// Names and the count of empty forms are ours.
    pub enum Slot {
        Open(Writer),
        Off,
        Pending,
    }

    /// Keeps the release of the slot as its own function.
    #[inline(never)]
    pub fn route_drops() {
        black_box(std::ptr::drop_in_place::<Slot> as *const ());
    }
}

pub mod buffers {
    use std::{fs::File, io::BufWriter};

    /// Other buffered files of the crate, so that their release is shared.
    #[inline(never)]
    pub unsafe fn buffer_drops(a: [*mut BufWriter<File>; 2], b: [*mut Option<BufWriter<File>>; 2]) {
        for at in a {
            std::ptr::drop_in_place(at);
        }
        for at in b {
            std::ptr::drop_in_place(at);
        }
    }
}
