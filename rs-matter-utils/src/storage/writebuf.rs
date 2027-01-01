/*
 *
 *    Copyright (c) 2022-2027 Project CHIP Authors
 *
 *    Licensed under the Apache License, Version 2.0 (the "License");
 *    you may not use this file except in compliance with the License.
 *    You may obtain a copy of the License at
 *
 *        http://www.apache.org/licenses/LICENSE-2.0
 *
 *    Unless required by applicable law or agreed to in writing, software
 *    distributed under the License is distributed on an "AS IS" BASIS,
 *    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *    See the License for the specific language governing permissions and
 *    limitations under the License.
 */

use crate::error::{BufferError, BufferErrorCode};

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct WriteBuf<'a> {
    pub(crate) buf: &'a mut [u8],
    buf_size: usize,
    start: usize,
    end: usize,
}

impl<'a> WriteBuf<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self::new_with(buf, 0, 0)
    }

    pub fn new_with(buf: &'a mut [u8], start: usize, end: usize) -> Self {
        let buf_size = buf.len();

        Self {
            buf,
            buf_size,
            start,
            end,
        }
    }

    pub fn get_start(&self) -> usize {
        self.start
    }

    pub fn get_tail(&self) -> usize {
        self.end
    }

    pub fn rewind_tail_to(&mut self, new_end: usize) {
        self.end = new_end;
    }

    pub fn forward_tail_by(&mut self, new_offset: usize) {
        self.end += new_offset
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[self.start..self.end]
    }

    pub fn empty_as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[self.end..self.buf_size]
    }

    pub fn split(self) -> (&'a mut [u8], Self) {
        let (head, tail) = self.buf.split_at_mut(self.end);
        (head, Self::new(tail))
    }

    pub fn split_str(self) -> (&'a str, Self) {
        let (bytes, wb) = self.split();

        (core::str::from_utf8(bytes).unwrap(), wb)
    }

    pub fn into_buf(self) -> &'a mut [u8] {
        self.buf
    }

    pub fn reset(&mut self) {
        self.buf_size = self.buf.len();
        self.start = 0;
        self.end = 0;
    }

    pub fn load(&mut self, wb: &WriteBuf) -> Result<(), BufferError> {
        if self.buf_size < wb.end {
            Err(BufferErrorCode::BufferTooSmall)?;
        }

        self.buf[0..wb.end].copy_from_slice(&wb.buf[..wb.end]);
        self.start = wb.start;
        self.end = wb.end;

        Ok(())
    }

    pub fn reserve(&mut self, reserve: usize) -> Result<(), BufferError> {
        // The buffer isn't pristine. This is caller misuse and the caller must fix the code.
        debug_assert!(self.end == 0 && self.start == 0 && self.buf_size == self.buf.len());

        if reserve > self.buf_size {
            Err(BufferErrorCode::BufferTooSmall.into())
        } else {
            self.start = reserve;
            self.end = reserve;
            Ok(())
        }
    }

    pub fn shrink(&mut self, with: usize) -> Result<(), BufferError> {
        if self.end + with <= self.buf_size {
            self.buf_size -= with;
            Ok(())
        } else {
            Err(BufferErrorCode::BufferTooSmall.into())
        }
    }

    pub fn expand(&mut self, by: usize) -> Result<(), BufferError> {
        if self.buf.len() - self.buf_size >= by {
            self.buf_size += by;
            Ok(())
        } else {
            Err(BufferErrorCode::BufferTooSmall.into())
        }
    }

    pub fn prepend_with<F>(&mut self, size: usize, f: F) -> Result<(), BufferError>
    where
        F: FnOnce(&mut Self),
    {
        if size <= self.start {
            f(self);
            self.start -= size;
            return Ok(());
        }
        Err(BufferErrorCode::BufferTooSmall.into())
    }

    pub fn prepend(&mut self, src: &[u8]) -> Result<(), BufferError> {
        self.prepend_with(src.len(), |x| {
            let dst_slice = &mut x.buf[(x.start - src.len())..x.start];
            dst_slice.copy_from_slice(src);
        })
    }

    pub fn append_with_buf<F, E>(&mut self, f: F) -> Result<usize, E>
    where
        F: FnOnce(&mut [u8]) -> Result<usize, E>,
    {
        let len = f(self.empty_as_mut_slice())?;
        self.end += len;

        Ok(len)
    }

    pub fn append_with<F>(&mut self, size: usize, f: F) -> Result<(), BufferError>
    where
        F: FnOnce(&mut Self),
    {
        if self.end + size <= self.buf_size {
            f(self);
            self.end += size;
            return Ok(());
        }
        Err(BufferErrorCode::BufferTooSmall.into())
    }

    pub fn append(&mut self, src: &[u8]) -> Result<(), BufferError> {
        self.copy_from_slice(src)
    }

    pub fn copy_from_slice(&mut self, src: &[u8]) -> Result<(), BufferError> {
        self.append_with(src.len(), |x| {
            x.buf[x.end..(x.end + src.len())].copy_from_slice(src);
        })
    }

    pub fn le_i8(&mut self, data: i8) -> Result<(), BufferError> {
        self.le_u8(data as u8)
    }

    pub fn le_u8(&mut self, data: u8) -> Result<(), BufferError> {
        self.append_with(1, |x| {
            x.buf[x.end] = data;
        })
    }

    pub fn le_u16(&mut self, data: u16) -> Result<(), BufferError> {
        self.append(&data.to_le_bytes())
    }

    pub fn le_i16(&mut self, data: i16) -> Result<(), BufferError> {
        self.append(&data.to_le_bytes())
    }

    pub fn le_u32(&mut self, data: u32) -> Result<(), BufferError> {
        self.append(&data.to_le_bytes())
    }

    pub fn le_i32(&mut self, data: i32) -> Result<(), BufferError> {
        self.append(&data.to_le_bytes())
    }

    pub fn le_u64(&mut self, data: u64) -> Result<(), BufferError> {
        self.append(&data.to_le_bytes())
    }

    pub fn le_i64(&mut self, data: i64) -> Result<(), BufferError> {
        self.append(&data.to_le_bytes())
    }
}

impl core::fmt::Write for WriteBuf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.append(s.as_bytes()).map_err(|_| core::fmt::Error)?;

        Ok(())
    }
}

/// Write the formatted string into `$f`, and split it off the buffer. Fails with a
/// `BufferError`
#[doc(hidden)]
#[macro_export]
#[collapse_debuginfo(yes)]
macro_rules! write_split {
    ($f:expr, $s:literal $(, $x:expr)* $(,)?) => {
        write!(&mut $f, $s $(, $x)*)
            .map(|()| $f.split_str())
            .map_err(|_| {
                $crate::error::BufferError::from($crate::error::BufferErrorCode::BufferTooSmall)
            })
    };
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::storage::WriteBuf;

    #[test]
    fn test_append_le_with_success() {
        let mut test_slice = [0; 22];
        let mut buf = WriteBuf::new(&mut test_slice);
        unwrap!(buf.reserve(5));

        unwrap!(buf.le_u8(1));
        unwrap!(buf.le_u16(65));
        unwrap!(buf.le_u32(0xcafebabe));
        unwrap!(buf.le_u64(0xcafebabecafebabe));
        unwrap!(buf.le_u16(64));
        assert_eq!(
            test_slice,
            [
                0, 0, 0, 0, 0, 1, 65, 0, 0xbe, 0xba, 0xfe, 0xca, 0xbe, 0xba, 0xfe, 0xca, 0xbe,
                0xba, 0xfe, 0xca, 64, 0
            ]
        );
    }

    #[test]
    fn test_len_param() {
        let mut test_slice = [0; 20];
        let mut buf = WriteBuf::new(&mut test_slice[..5]);
        unwrap!(buf.reserve(5));

        let _ = buf.le_u8(1);
        let _ = buf.le_u16(65);
        let _ = buf.le_u32(0xcafebabe);
        let _ = buf.le_u64(0xcafebabecafebabe);
        // All of the above must return error, and hence the slice shouldn't change
        assert_eq!(test_slice, [0; 20]);
    }

    #[test]
    fn test_overrun() {
        let mut test_slice = [0; 20];
        let mut buf = WriteBuf::new(&mut test_slice);
        unwrap!(buf.reserve(4));
        unwrap!(buf.le_u64(0xcafebabecafebabe));
        unwrap!(buf.le_u64(0xcafebabecafebabe));
        // Now the buffer is fully filled up, so no further puts will happen

        if buf.le_u8(1).is_ok() {
            panic!("Should return error")
        }

        if buf.le_u16(65).is_ok() {
            panic!("Should return error")
        }

        if buf.le_u32(0xcafebabe).is_ok() {
            panic!("Should return error")
        }

        if buf.le_u64(0xcafebabecafebabe).is_ok() {
            panic!("Should return error")
        }
    }

    #[test]
    fn test_as_slice() {
        let mut test_slice = [0; 20];
        let mut buf = WriteBuf::new(&mut test_slice);
        unwrap!(buf.reserve(5));

        unwrap!(buf.le_u8(1));
        unwrap!(buf.le_u16(65));
        unwrap!(buf.le_u32(0xcafebabe));
        unwrap!(buf.le_u64(0xcafebabecafebabe));

        let new_slice: [u8; 3] = [0xa, 0xb, 0xc];
        unwrap!(buf.prepend(&new_slice));

        assert_eq!(
            buf.as_slice(),
            [
                0xa, 0xb, 0xc, 1, 65, 0, 0xbe, 0xba, 0xfe, 0xca, 0xbe, 0xba, 0xfe, 0xca, 0xbe,
                0xba, 0xfe, 0xca
            ]
        );
    }

    #[test]
    fn test_copy_as_slice() {
        let mut test_slice = [0; 20];
        let mut buf = WriteBuf::new(&mut test_slice);
        unwrap!(buf.reserve(5));

        unwrap!(buf.le_u16(65));
        let new_slice: [u8; 5] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        unwrap!(buf.copy_from_slice(&new_slice));
        unwrap!(buf.le_u32(65));
        assert_eq!(
            test_slice,
            [0, 0, 0, 0, 0, 65, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 65, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn test_copy_as_slice_overrun() {
        let mut test_slice = [0; 20];
        let mut buf = WriteBuf::new(&mut test_slice[..7]);
        unwrap!(buf.reserve(5));

        unwrap!(buf.le_u16(65));
        let new_slice: [u8; 5] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        if buf.copy_from_slice(&new_slice).is_ok() {
            panic!("This should have returned error")
        }
    }

    #[test]
    fn test_prepend() {
        let mut test_slice = [0; 20];
        let mut buf = WriteBuf::new(&mut test_slice);
        unwrap!(buf.reserve(5));

        unwrap!(buf.le_u16(65));
        let new_slice: [u8; 5] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        unwrap!(buf.prepend(&new_slice));
        assert_eq!(
            test_slice,
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 65, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn test_prepend_overrun() {
        let mut test_slice = [0; 20];
        let mut buf = WriteBuf::new(&mut test_slice);
        unwrap!(buf.reserve(5));

        unwrap!(buf.le_u16(65));
        let new_slice: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        if buf.prepend(&new_slice).is_ok() {
            panic!("Prepend should return error")
        }
    }

    #[test]
    fn test_rewind_tail() {
        let mut test_slice = [0; 20];
        let mut buf = WriteBuf::new(&mut test_slice);
        unwrap!(buf.reserve(5));

        unwrap!(buf.le_u16(65));

        let anchor = buf.get_tail();

        let new_slice: [u8; 5] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        unwrap!(buf.copy_from_slice(&new_slice));
        assert_eq!(buf.as_slice(), [65, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,]);

        buf.rewind_tail_to(anchor);
        unwrap!(buf.le_u16(66));
        assert_eq!(buf.as_slice(), [65, 0, 66, 0,]);
    }
}
