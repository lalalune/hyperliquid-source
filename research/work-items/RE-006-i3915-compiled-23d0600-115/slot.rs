let Some((_, i)) = self.slots.swap_remove_entry(&id) else {
    return false;
};
