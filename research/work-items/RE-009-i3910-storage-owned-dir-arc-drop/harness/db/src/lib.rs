#![forbid(unsafe_code)]
//! OwnedDbDir lifetime and `ArcInner<OwnedDbDir>` drop glue reconstruction (`0x1696780..0x1696867`, 231 B).

use base::Singleton;
use std::sync::Arc;

#[cfg(ctl_inline_once)]
static LOCAL_BUILD_MODE: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| std::env::args().collect::<Vec<_>>().join(" "));

pub struct OwnedDbDir {
    dir: String,
    _registration: Singleton,
}

impl OwnedDbDir {
    #[inline(never)]
    pub fn new(dir: String) -> Arc<Self> {
        assert!(!dir.contains("checkpoint"), "OwnedDbDir invalid dir {dir}");
        let registration = Singleton::new("OwnedDbDir", &dir);
        Arc::new(Self {
            dir,
            _registration: registration,
        })
    }

    pub fn path(&self) -> &str {
        &self.dir
    }
}

impl Drop for OwnedDbDir {
    fn drop(&mut self) {
        #[cfg(not(ctl_inline_once))]
        {
            let _ = base::is_prod();
        }
        #[cfg(ctl_inline_once)]
        {
            let _ = &*LOCAL_BUILD_MODE;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OwnedDbDir;

    #[test]
    fn ownership_releases_on_final_strong_drop() {
        let a = OwnedDbDir::new("arc_drop_test/alpha".to_owned());
        let b = a.clone();
        let w = std::sync::Arc::downgrade(&a);
        assert_eq!(a.path(), "arc_drop_test/alpha");
        drop(a);
        assert!(w.upgrade().is_some());
        drop(b);
        assert!(w.upgrade().is_none());
        let c = OwnedDbDir::new("arc_drop_test/alpha".to_owned());
        assert_eq!(c.path(), "arc_drop_test/alpha");
        drop(c);
        drop(w);
    }

    #[test]
    #[should_panic(expected = "Singleton already created")]
    fn duplicate_live_owner_panics() {
        let _a = OwnedDbDir::new("arc_drop_test/dup".to_owned());
        let _b = OwnedDbDir::new("arc_drop_test/dup".to_owned());
    }

    #[test]
    #[should_panic(expected = "OwnedDbDir invalid dir")]
    fn checkpoint_dir_is_rejected() {
        let _ = OwnedDbDir::new("arc_drop_test/checkpoint_0".to_owned());
    }
}
