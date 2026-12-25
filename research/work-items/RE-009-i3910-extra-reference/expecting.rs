// A single address-taken instance of the registered visitor. Never executed.
#[allow(dead_code)]
#[path = "expecting_wave3.rs"]
mod expecting_wave3;

fn main() {
    std::hint::black_box(
        expecting_wave3::exp_173_struct_variant_filesnapshotrequest_l4snapshots as *const (),
    );
}
