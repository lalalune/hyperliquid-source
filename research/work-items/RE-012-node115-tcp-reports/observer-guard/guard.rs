//! Compile-only dispatch boundary. No runtime or executor is started.
use std::sync::Once;

static OBSERVERS: Once = Once::new();

#[cfg(not(test))]
extern "Rust" {
    fn submit_observer(name: &str, parameter: f64);
}

fn schedule(label: &str, parameter: f64) {
    let family = "tokio_scheduled_observer";
    let name = format!("{family}_{label}");
    // The probe leaves task construction and executor ownership outside this boundary.
    unsafe { submit_observer(&name, parameter) }
}

#[no_mangle]
pub fn prepare_reporter() {
    OBSERVERS.call_once(|| {
        schedule("fast", 1.0);
        schedule("slow", 30.0);
    });
}

#[cfg(test)]
unsafe fn submit_observer(name: &str, parameter: f64) {
    println!("{name} {}", parameter.to_bits());
}

#[test]
fn shared_first_use() {
    prepare_reporter();
    prepare_reporter();
}
