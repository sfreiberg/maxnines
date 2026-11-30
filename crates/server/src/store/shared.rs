//! What metrics stores have in common: how far agents can be trusted.

/// Agents choose these names and how many series they have, so each is limited to
/// stop one agent filling the database or the server's memory.
pub const MAX_NAME_BYTES: usize = 512;
pub const MAX_TEXT_BYTES: usize = 2048;
pub const MAX_SERIES_PER_HOST: usize = 100_000;

/// Cut at a character boundary, as text can be anything.
pub fn shortened(text: &str) -> &str {
    if text.len() <= MAX_TEXT_BYTES {
        return text;
    }
    let mut end = MAX_TEXT_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The label of an entry in a map of objects, like a network interface, in what
/// collectors' output was stored as.
pub const ENTRY_LABEL: &str = "key";
