            // Specialize ownership transfer through a pending Content. The
            // allocation may unwind, in which case it drops as a whole.
            use core::mem::ManuallyDrop;
            #[repr(transparent)]
            struct Pending(ManuallyDrop<Content>);
            impl Drop for Pending {
                #[inline(always)]
                fn drop(&mut self) {
                    // SAFETY: success disables this destructor before taking
                    // the value. On failure this is the only drop.
                    unsafe { ManuallyDrop::drop(&mut self.0) }
                }
            }

            let pending = Pending(ManuallyDrop::new(tri!(value.serialize(self))));
            let mut storage = Box::<Content>::new_uninit();
            let mut pending = ManuallyDrop::new(pending);
            // SAFETY: the pending guard is now inert and never read again.
            let value = unsafe { ManuallyDrop::take(&mut pending.0) };
            match value {
                Content::Struct(name, fields) => {
                    let (ptr, len, cap) = fields.into_raw_parts();
                    // SAFETY: same type, allocator and all three unmodified
                    // parts, immediately reunited with no intervening use.
                    let fields = unsafe { Vec::from_raw_parts(ptr, len, cap) };
                    storage.write(Content::Struct(name, fields));
                }
                other => {
                    storage.write(other);
                }
            }
            // SAFETY: both arms write exactly one initialized Content.
            let inside = unsafe { storage.assume_init() };
            Ok(Content::NewtypeVariant(name, variant_index, variant, inside))
