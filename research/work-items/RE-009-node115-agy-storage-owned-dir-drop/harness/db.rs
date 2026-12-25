//! OwnedDbDir lifetime layout matching node #115 0x1696780..0x1696867
//! (core::ptr::drop_in_place<alloc::sync::ArcInner<OwnedDbDir>>).
use std::sync::Arc;

pub struct OwnedDbDir {
    pub dir: String,
    pub registration: base::Singleton,
}

impl Drop for OwnedDbDir {
    fn drop(&mut self) {
        let _ = base::get_build_mode();
    }
}

#[inline(never)]
pub fn make_dir(dir: String, registration: base::Singleton) -> Arc<OwnedDbDir> {
    Arc::new(OwnedDbDir { dir, registration })
}

#[inline(never)]
pub fn drop_dir(dir: Arc<OwnedDbDir>) {
    drop(dir);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn owned_db_dir_arc_drop_releases_and_forces_build_mode() {
        let arc = make_dir(
            String::from("fixture/db"),
            base::Singleton {
                namespace: "OwnedDbDir",
                name: String::from("fixture/db"),
                renamed: false,
            },
        );
        let cloned = Arc::clone(&arc);
        assert_eq!(Arc::strong_count(&arc), 2);
        drop_dir(arc);
        assert_eq!(Arc::strong_count(&cloned), 1);
        assert_eq!(cloned.dir, "fixture/db");
        assert_eq!(cloned.registration.name, "fixture/db");
        drop_dir(cloned);
        assert_eq!(base::get_build_mode()[0], 1);
    }

    #[test]
    fn layout_matches_node115_arc_inner_offsets() {
        assert_eq!(std::mem::size_of::<OwnedDbDir>(), 72);
        assert_eq!(std::mem::offset_of!(OwnedDbDir, dir), 0);
        assert_eq!(std::mem::offset_of!(OwnedDbDir, registration), 24);
        static DROP_COUNT: AtomicUsize = AtomicUsize::new(0);
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                DROP_COUNT.fetch_add(1, Ordering::SeqCst);
            }
        }
        let g = Guard;
        drop(g);
        assert_eq!(DROP_COUNT.load(Ordering::SeqCst), 1);
    }
}
