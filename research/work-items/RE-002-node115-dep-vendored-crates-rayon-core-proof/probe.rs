#![allow(dead_code)]
mod job;
mod unwind;
mod latch {
    pub trait Latch {
        unsafe fn set(this: *const Self);
    }
    impl Latch for &std::sync::atomic::AtomicBool {
        unsafe fn set(this: *const Self) {
            (*this).store(true, std::sync::atomic::Ordering::Release);
        }
    }
}

#[no_mangle]
pub fn retain(input: &u64, ready: &std::sync::atomic::AtomicBool) -> u64 {
    let job = job::StackJob::new(move |queued| (*input, queued), ready);
    unsafe {
        let handle = job.as_job_ref();
        std::hint::black_box(handle).execute();
        let (word, queued) = job.into_result();
        word + queued as u64
    }
}
