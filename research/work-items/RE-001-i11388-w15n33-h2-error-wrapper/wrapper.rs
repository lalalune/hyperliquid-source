// SPDX-License-Identifier: MIT
// Independent reconstruction of node #115 ELF VA 0x1734ac0.
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::mem::MaybeUninit;
#[repr(C)]
pub struct Site { pub metadata: *const Metadata, pub unused: usize, pub interest: AtomicU8 }
#[repr(C)]
pub struct Metadata { pub prefix: [usize; 6], pub fields: [usize; 4] }
#[repr(C)]
pub struct Field { pub words: [usize; 4], pub index: usize }
#[repr(C)]
pub struct Argument { pub value: *const Owned, pub formatter: *const u8 }
#[repr(C)]
pub struct Format { pub template: *const u8, pub argument: *const Argument }
#[repr(C)]
pub struct Value { pub field: *const Field, pub format: *const Format, pub vtable: *const u8 }
#[repr(C)]
pub struct Values { pub entries: *const Value, pub count: usize, pub fields: *const [usize; 4] }
#[repr(C)]
pub struct Event { pub parent_tag: usize, pub inactive_parent: MaybeUninit<usize>, pub values: *const Values, pub metadata: *const Metadata }
#[repr(C)]
pub struct Owned(pub [usize; 5]);
unsafe extern "Rust" {
    static maximum: AtomicUsize;
    static callsite: Site;
    static template: u8;
    static value_vtable: u8;
    static formatter: u8;
    static panic_message: u8;
    static panic_location: u8;
    fn enabled(metadata: *const Metadata, interest: u8) -> bool;
    fn register(site: *const Site) -> u8;
    fn emit(event: &Event);
    fn cleanup(value: *mut Owned);
    fn failed(message: *const u8, length: usize, location: *const u8) -> !;
}
impl Drop for Owned {
    fn drop(&mut self) { unsafe { cleanup(self) } }
}
/// # Safety
/// Input transfers an initialized five-word owned value. Dependencies must honor
/// the target ABI and field layouts; this is not a safe public Hyper API.
#[no_mangle]
pub unsafe fn reconstructed(input: *mut Owned) {
    let owned = input.read();
    if maximum.load(Ordering::Relaxed) < 2 {
        let mut interest = callsite.interest.load(Ordering::Relaxed);
        let cached = interest.wrapping_sub(1) < 2;
        let ready = if cached { true } else if interest != 0 {
            let registered = register(&raw const callsite);
            interest = registered;
            registered != 0
        } else { false };
        if ready && enabled(callsite.metadata, interest) {
            // Reload metadata after the enable callback, as in the native body.
            let metadata = callsite.metadata;
            let fields = &(*metadata).fields;
            if fields[1] == 0 {
                failed(&raw const panic_message, 34, &raw const panic_location);
            }
            let field = Field { words: *fields, index: 0 };
            let argument = Argument { value: &owned, formatter: &raw const formatter };
            let format = Format { template: &raw const template, argument: &argument };
            let value = Value { field: &field, format: &format, vtable: &raw const value_vtable };
            let values = Values { entries: &value, count: 1, fields };
            let event = Event { parent_tag: 1, inactive_parent: MaybeUninit::uninit(), values: &values, metadata };
            emit(&event);
        }
    }
    // Drop also runs when registration, enable, field checking or emit unwinds.
}
