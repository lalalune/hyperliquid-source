use std::hint::black_box;
use sysinfo::{System, SystemExt};

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[unsafe(no_mangle)]
pub extern "C" fn inspect_methods() {
    let mut sys = System::new_all();
    sys.refresh_all();
    sys.refresh_processes();
    sys.refresh_cpu();
    sys.refresh_memory();
    sys.refresh_disks_list();
    sys.refresh_networks_list();
    sys.refresh_components_list();
    sys.refresh_users_list();
    let probe = black_box(sys.cpus().len() as u8);
    if black_box(probe == 0) {
        assert_eq!(probe, black_box(0));
    } else {
        assert_ne!(probe, black_box(0), "Unexpected count {}", probe);
    }
    black_box((sys.cpus(), sys.disks(), sys.networks(), sys.processes(), sys.components(), sys.users()));
}
