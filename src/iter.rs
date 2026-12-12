#![forbid(unsafe_code)]

use core::convert::TryInto;

#[allow(missing_docs)]
pub struct Bytes<'a> {
    // Input since the last commit, including the part already scanned.
    buf: &'a [u8],
    pos: usize,
}

#[allow(missing_docs)]
impl<'a> Bytes<'a> {
    #[inline(always)]
    pub fn new(buf: &'a [u8]) -> Bytes<'a> {
        Bytes { buf, pos: 0 }
    }

    #[inline(always)]
    pub fn pos(&self) -> usize {
        self.pos
    }

    #[inline(always)]
    pub fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    #[inline(always)]
    pub fn peek_ahead(&self, n: usize) -> Option<u8> {
        self.as_ref().get(n).copied()
    }

    #[inline(always)]
    pub fn peek_n<const N: usize>(&self) -> Option<[u8; N]> {
        self.as_ref().get(..N)?.try_into().ok()
    }

    #[inline(always)]
    pub fn bump(&mut self) {
        self.advance(1);
    }

    #[inline(always)]
    pub fn advance(&mut self, n: usize) {
        assert!(n <= self.len());
        self.pos += n;
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    #[inline(always)]
    pub fn slice(&mut self) -> &'a [u8] {
        let (head, rest) = self.buf.split_at(self.pos);
        self.buf = rest;
        self.pos = 0;
        head
    }

    /// Consume the scanned bytes and delimiter only if the delimiter matches.
    #[inline(always)]
    pub(crate) fn take_before(&mut self, delimiter: &[u8]) -> Option<&'a [u8]> {
        let (head, rest) = self.buf.split_at(self.pos);
        self.buf = rest.strip_prefix(delimiter)?;
        self.pos = 0;
        Some(head)
    }

    /// Return the scanned bytes without the trailing delimiter, consuming both.
    #[inline(always)]
    pub fn slice_skip(&mut self, skip: usize) -> &'a [u8] {
        let head = self.slice();
        &head[..head.len() - skip]
    }

    #[inline(always)]
    pub fn commit(&mut self) {
        self.buf = &self.buf[self.pos..];
        self.pos = 0;
    }

    #[inline(always)]
    pub fn advance_and_commit(&mut self, n: usize) {
        self.advance(n);
        self.commit();
    }

    #[inline(always)]
    pub fn as_ptr(&self) -> *const u8 {
        self.as_ref().as_ptr()
    }

    #[inline(always)]
    pub fn start(&self) -> *const u8 {
        self.buf.as_ptr()
    }

    #[inline(always)]
    pub fn end(&self) -> *const u8 {
        self.buf.as_ptr_range().end
    }

    #[inline(always)]
    pub fn set_cursor(&mut self, ptr: *const u8) {
        assert!(ptr >= self.start() && ptr <= self.end());
        self.pos = ptr as usize - self.start() as usize;
    }
}

impl AsRef<[u8]> for Bytes<'_> {
    #[inline(always)]
    fn as_ref(&self) -> &[u8] {
        &self.buf[self.pos..]
    }
}

impl Iterator for Bytes<'_> {
    type Item = u8;

    #[inline(always)]
    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }
}

#[cfg(test)]
mod tests {
    use super::Bytes;

    #[test]
    fn commit_keeps_slices_in_the_original_buffer() {
        let input = b"Host: example.org\r\n\r\n";
        let mut bytes = Bytes::new(input);
        bytes.advance(5);
        let name = bytes.slice_skip(1);
        bytes.advance_and_commit(1);
        assert_eq!(bytes.peek_n(), Some(*b"example"));
        bytes.advance(13);
        let value = bytes.slice_skip(2);
        assert_eq!(bytes.pos(), 0);
        assert_eq!(bytes.as_ref(), b"\r\n");
        assert_eq!(name, b"Host");
        assert_eq!(name.as_ptr(), input.as_ptr());
        assert_eq!(value, b"example.org");
        assert_eq!(value.as_ptr(), input[6..].as_ptr());
    }

    #[test]
    fn take_before_waits_for_the_full_delimiter() {
        let mut bytes = Bytes::new(b"Host: example.org\r");
        bytes.advance(4);
        assert_eq!(bytes.take_before(b":\t"), None);
        assert_eq!(bytes.pos(), 4);
        assert_eq!(bytes.take_before(b": "), Some(&b"Host"[..]));
        assert_eq!(bytes.pos(), 0);
        bytes.advance(11);
        assert_eq!(bytes.take_before(b"\r\n"), None);
        assert_eq!(bytes.as_ref(), b"\r");
        assert_eq!(bytes.slice(), b"example.org");
    }

    #[test]
    fn rewind_and_consume_last_byte() {
        let mut bytes = Bytes::new(b"abc");
        bytes.bump();
        let saved = bytes.as_ptr();
        bytes.advance(2);
        assert_eq!(bytes.next(), None);
        bytes.set_cursor(saved);
        assert_eq!(bytes.peek_ahead(1), Some(b'c'));
        assert_eq!(bytes.peek_ahead(2), None);
        assert_eq!(bytes.next(), Some(b'b'));
        assert_eq!(bytes.next(), Some(b'c'));
        assert_eq!(bytes.slice(), b"abc");
        assert!(bytes.is_empty());
        assert_eq!(bytes.start(), bytes.end());
    }
}
