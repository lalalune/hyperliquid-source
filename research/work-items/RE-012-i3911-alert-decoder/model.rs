//! Compile-only JSON specialization of the net-utils IP limiter file schema.
#[derive(Debug, serde::Deserialize)]
pub struct AlertConfig {
    pub bucket_limit_mult_threshold: u64,
}

#[inline(never)]
pub fn load(text: &str) -> serde_json::Result<AlertConfig> {
    serde_json::from_str(text)
}

// Extra drop users in the Deserializer unit, following the second build of
// RE-002-node115-elf-json-struct-readers. These have no node attribution.
#[cfg(not(control))]
mod users {
    use std::io::Error;
    type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
    trait Release {
        fn single<T>(&mut self, err: Error);
        fn pair<T>(&mut self, errs: [Error; 2]);
    }
    impl Release for Reader {
        #[inline(never)]
        fn single<T>(&mut self, err: Error) {
            drop(err)
        }
        #[inline(never)]
        fn pair<T>(&mut self, errs: [Error; 2]) {
            drop(errs)
        }
    }

    #[inline(never)]
    pub fn retain() {
        std::hint::black_box([
            Reader::single::<u8> as *const (),
            Reader::pair::<u8> as *const (),
        ]);
    }
}
#[cfg(not(control))]
pub use users::retain;
#[cfg(control)]
pub fn retain() {}
