fn main() {
    std::hint::black_box([
        slot_key as *const (), acct_key as *const (), code_key as *const (),
        slot_read as *const (), account_read as *const (), code_read as *const (),
        erase_account as *const (), erase_slot as *const (),
        write as *const (), get as *const (), many as *const (),
        copy_prefix as *const (), reserve_slots as *const (),
    ]);
}
