use node115_db::db_home::CheckpointHome;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let mut cases = 0;
    for root in ["", "/", "db", "db//", "/δ", "a/./b", "./", "x\0y"] {
        let home = CheckpointHome(root.to_owned());
        for height in [0, 1, 10, 1 << 63, u64::MAX] {
            let path = home.path(black_box(height));
            assert_eq!(
                path.as_os_str().as_encoded_bytes(),
                format!("{root}/checkpoint/{height}").as_bytes()
            );
            cases += 1;
        }
    }
    println!("{cases} directory spellings passed");
}
