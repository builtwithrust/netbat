//! Byte buffers for Win32 APIs that fill caller-allocated, variable-length structs.

/// Zeroed buffer of at least `bytes` bytes, 8-byte aligned so casting to Win32 table/struct types is sound.
pub(crate) struct AlignedBuf(Vec<u64>);

#[allow(dead_code)]
impl AlignedBuf {
    pub fn new(bytes: usize) -> Self {
        Self(vec![0u64; bytes.div_ceil(8).max(1)])
    }

    pub fn len(&self) -> usize {
        self.0.len() * 8
    }

    pub fn as_ptr<T>(&self) -> *const T {
        self.0.as_ptr().cast()
    }

    pub fn as_mut_ptr<T>(&mut self) -> *mut T {
        self.0.as_mut_ptr().cast()
    }

    /// Rows of a Win32 `{ count; ROW table[ANY_SIZE]; }` struct, with the OS-reported `count`
    /// clamped to what actually fits in this buffer.
    ///
    /// # Safety
    /// `rows` must point inside this buffer and the API must have filled it with `R` values.
    pub unsafe fn rows<R>(&self, rows: *const R, count: usize) -> &[R] {
        let offset = (rows as usize).saturating_sub(self.0.as_ptr() as usize);
        let fit = self.len().saturating_sub(offset) / std::mem::size_of::<R>().max(1);
        std::slice::from_raw_parts(rows, count.min(fit))
    }
}
