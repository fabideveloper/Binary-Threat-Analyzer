//! Wildcards for the search language: `*` matches any run of characters, `?` exactly one,
//! and the pattern has to cover the whole value. Both sides arrive lower-cased.
//!
//! The pattern is split at its stars. The first piece must start the value and the last
//! one end it; the pieces between are found left to right, each at its first occurrence,
//! which never loses a match because a star can absorb whatever the next piece skips.
//! Pieces up to 64 characters are found with the bit-parallel Shift-And search, so a match
//! takes one pass over the value however the pattern is built.

#[derive(Clone, Copy, PartialEq, Debug)]
enum Tok {
    Any,
    Is(char),
}

fn toks(piece: &str) -> Vec<Tok> {
    piece.chars().map(|c| if c == '?' { Tok::Any } else { Tok::Is(c) }).collect()
}

fn fits(t: Tok, c: char) -> bool {
    match t {
        Tok::Any => true,
        Tok::Is(x) => x == c,
    }
}

/// The byte length of the prefix of `s` that `toks` matches.
fn prefix(toks: &[Tok], s: &str) -> Option<usize> {
    let mut chars = s.char_indices();
    for &t in toks {
        let (_, c) = chars.next()?;
        if !fits(t, c) {
            return None;
        }
    }
    Some(chars.next().map_or(s.len(), |(i, _)| i))
}

/// Where the suffix of `s` that `toks` matches begins.
fn suffix(toks: &[Tok], s: &str) -> Option<usize> {
    let mut chars = s.char_indices().rev();
    let mut start = s.len();
    for &t in toks.iter().rev() {
        let (i, c) = chars.next()?;
        if !fits(t, c) {
            return None;
        }
        start = i;
    }
    Some(start)
}

struct Piece {
    toks: Vec<Tok>,
    any: u64,
    ascii: Box<[u64; 128]>,
    other: Vec<(char, u64)>,
}

impl Piece {
    fn new(toks: Vec<Tok>) -> Self {
        let mut p = Piece { any: 0, ascii: Box::new([0; 128]), other: Vec::new(), toks: Vec::new() };
        for (i, &t) in toks.iter().enumerate().take(64) {
            let bit = 1u64 << i;
            match t {
                Tok::Any => p.any |= bit,
                Tok::Is(c) if c.is_ascii() => p.ascii[c as usize] |= bit,
                Tok::Is(c) => match p.other.iter_mut().find(|(x, _)| *x == c) {
                    Some((_, mask)) => *mask |= bit,
                    None => p.other.push((c, bit)),
                },
            }
        }
        p.toks = toks;
        p
    }

    fn mask(&self, c: char) -> u64 {
        self.any | if c.is_ascii() { self.ascii[c as usize] } else { self.other.iter().find(|(x, _)| *x == c).map_or(0, |(_, m)| *m) }
    }

    /// The byte offset right after the first occurrence of this piece in `s`.
    fn find(&self, s: &str) -> Option<usize> {
        let n = self.toks.len();
        if n > 64 {
            return s.char_indices().find_map(|(i, _)| prefix(&self.toks, &s[i..]).map(|len| i + len));
        }
        let goal = 1u64 << (n - 1);
        let mut state = 0u64;
        for (i, c) in s.char_indices() {
            state = ((state << 1) | 1) & self.mask(c);
            if state & goal != 0 {
                return Some(i + c.len_utf8());
            }
        }
        None
    }
}

pub struct Glob {
    head: Vec<Tok>,
    middle: Vec<Piece>,
    /// None when the pattern has no `*` at all.
    tail: Option<Vec<Tok>>,
}

impl Glob {
    pub fn new(pattern: &str) -> Self {
        let mut pieces: Vec<&str> = pattern.split('*').collect();
        let head = toks(pieces.remove(0));
        let Some(last) = pieces.pop() else { return Glob { head, middle: Vec::new(), tail: None } };
        let middle = pieces.into_iter().filter(|p| !p.is_empty()).map(|p| Piece::new(toks(p))).collect();
        Glob { head, middle, tail: Some(toks(last)) }
    }

    pub fn matches(&self, s: &str) -> bool {
        let Some(after_head) = prefix(&self.head, s) else { return false };
        let Some(tail) = &self.tail else { return after_head == s.len() };
        let rest = &s[after_head..];
        let Some(tail_start) = suffix(tail, rest) else { return false };
        let mut between = &rest[..tail_start];
        for piece in &self.middle {
            match piece.find(between) {
                Some(end) => between = &between[end..],
                None => return false,
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::Glob;

    fn m(pattern: &str, s: &str) -> bool {
        Glob::new(pattern).matches(s)
    }

    #[test]
    fn wildcards() {
        assert!(m("*.exe", "setup.exe"));
        assert!(!m("*.exe", "setup.exe.txt"));
        assert!(m("?eadme", "readme"));
        assert!(!m("?eadme", "eadme"));
        assert!(m("*", ""));
        assert!(m("**", "abc"));
        assert!(m("a*b*c", "abc"));
        assert!(m("a*b*c", "a-b-b-c"));
        assert!(!m("a*b*c", "a-c-b"));
        assert!(!m("ab*ba", "aba"));
        assert!(m("ab*ba", "abba"));
        assert!(m("*a?c*", "xxabcxx"));
        assert!(!m("*a?c*", "xxacxx"));
        assert!(m("c:\\*\\temp\\*", "c:\\users\\ann\\temp\\x.ps1"));
        assert!(m("[ab]*", "[ab]x"));
        assert!(!m("[ab]*", "ax"));
        assert!(m("*ä?ö*", "xäüöy"));
        assert!(m("?", "ä"));
        assert!(!m("??", "ä"));
        assert!(m("*aaaaaaaaab", &format!("{}b", "a".repeat(5000))));
        let long = "x".repeat(70);
        assert!(m(&format!("*{long}*"), &format!("ab{long}cd")));
        assert!(!m(&format!("*{long}y*"), &format!("ab{long}cd")));
        let wild = format!("*{}?z*", "?".repeat(66));
        assert!(m(&wild, &format!("{}z", "q".repeat(67))));
        assert!(!m(&wild, &format!("{}z", "q".repeat(66))));
    }
}
