use base::singleton_set::Singleton;
use std::sync::Arc;



/// Arc contents at 0x1696780
pub struct OwnedDbDir {
    dir: String,
    _singleton: Singleton,
}

impl Drop for OwnedDbDir {
    fn drop(&mut self) {
        let _ = base::build_mode::arguments();
    }
}

impl OwnedDbDir {
    /// 0x16961b0
    pub fn new(dir: String) -> Arc<Self> {
        assert!(!dir.contains("checkpoint"), "OwnedDbDir invalid dir {dir}");
        let singleton = Singleton::new("OwnedDbDir", &dir);
        Arc::new(Self { dir, _singleton: singleton })
    }

    pub fn dir(&self) -> &str {
        &self.dir
    }
}
