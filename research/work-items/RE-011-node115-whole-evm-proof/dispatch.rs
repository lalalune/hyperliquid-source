#![no_std]

#[repr(u8)]
pub enum Exit {
    Return = 2,
    Revert = 16,
}

// Opaque tail destination. No captured code is linked or executed.
unsafe extern "C" {
    fn finish(vm: *mut u8, memory: *mut u8, kind: Exit) -> u8;
}

#[no_mangle]
pub unsafe extern "C" fn op_return(vm: *mut u8, host: *mut u8) -> u8 {
    finish(vm, host.add(0x250), Exit::Return)
}

#[no_mangle]
pub unsafe extern "C" fn op_revert(vm: *mut u8, host: *mut u8) -> u8 {
    if *vm.add(0x1a9) < 4 {
        core::hint::cold_path();
        return 0x2b;
    }
    finish(vm, host.add(0x250), Exit::Revert)
}
