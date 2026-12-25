//! Model of the #115 production-monitor watch list (vtable 0x63fe5b8, slots +0x18/+0x20/+0x28).
//! Compiled and compared only, never run. The `plain_vec` and `collect_only` cfgs are source controls.

/// Tag 0 takes the direct age call (0x1567c10 -> 0x64e0a50); tag 1 the `find` listing (0x1501f40).
pub enum FodName {
    File(String),
    Dir(String),
}

/// 40-byte entry: tag +0x00, path String +0x08, base age threshold f64 +0x20 (loaded at 0x156691f).
pub struct Watched {
    pub fod: FodName,
    pub max_age_secs: f64,
}

pub trait Monitor {
    fn watched(&self) -> Vec<Watched>;
}

/// The zero-sized monitor of vtable 0x63fe5b8 (drop none, size 0, align 1).
pub struct Client;

impl Monitor for Client {
    fn watched(&self) -> Vec<Watched> {
        let list = vec![Watched {
            fod: FodName::File("/tmp/zip_and_upload_ren".to_string()),
            max_age_secs: 1800.0,
        }];
        #[cfg(not(any(plain_vec, collect_only)))]
        return list.into_iter().map(|w| w).collect();
        #[cfg(collect_only)]
        return list.into_iter().collect();
        #[cfg(plain_vec)]
        return list;
    }
}

#[inline(never)]
pub fn monitor() -> &'static dyn Monitor {
    &Client
}
