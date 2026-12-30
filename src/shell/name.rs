//! Remote names, as bytes and as the text the shell shows and reads.
//!
//! A file name on an NFS server is a string of bytes. NFSv2 and NFSv3 give it
//! no encoding at all (RFC 1094 sec. 2.3.7, RFC 1813 sec. 2.5), and NFSv4,
//! which asks for UTF-8, defines the type as opaque and notes that servers
//! holding other bytes are common (RFC 7530 sec. 12.3). The shell is text:
//! what the operator types is a `String`, and what is printed goes to a
//! terminal. A name held as text would lose the bytes that are not UTF-8,
//! and then name a different file or none.
//!
//! So a name travels as bytes, and has one escaped text form for both
//! directions, written in printable ASCII and nothing else:
//!
//! * a byte from 0x20 to 0x7E stands for itself;
//! * a backslash is written `\\`;
//! * every other byte is written `\xNN`, and so is a `/` inside a name,
//!   which in a typed path would otherwise end the component.
//!
//! [`escape`] writes that form and [`unescape`] reads it back to the same
//! bytes.
//!
//! Valid UTF-8 is escaped like any other byte above 0x7E, on purpose. Text
//! that is drawn cannot be trusted to show what is there: the precomposed
//! and the decomposed spelling of an accented letter draw alike and are
//! different names, a Cyrillic `a` draws like a Latin one, and a soft
//! hyphen, a word joiner or a tag character draws as nothing at all. No list
//! of such characters is ever complete. An allow-list of printable ASCII is,
//! and it makes every listing show each name's bytes exactly, in a form
//! that typed back is that name and no other. The price is that a name in
//! another script is listed as hex.
//!
//! Reading stays lenient: typed text that is not an escape is taken as its
//! UTF-8 bytes, so a name can still be typed in its own script.

use std::fmt::Write as _;

/// What gets a `\xNN` besides control characters and bytes that are not
/// UTF-8.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Also {
    /// A `/`: the text is one name, and goes into a path as one component.
    Slash,
    /// A `/` and white space: the text is one name and one typed argument.
    SlashAndSpace,
    /// Nothing more: the text is a whole path, whose slashes separate.
    Nothing,
}

/// The escaped text of a name, for printing. Put in a path and typed back,
/// it is one component that names the same entry.
pub(crate) fn escape(raw: &[u8]) -> String {
    escape_with(raw, Also::Slash)
}

/// The escaped text of a name as an argument to type: [`escape`], with white
/// space escaped too, so that the shell's argument splitting leaves the name
/// in one piece. Tab completion inserts this form.
pub(crate) fn escape_typed(raw: &[u8]) -> String {
    escape_with(raw, Also::SlashAndSpace)
}

/// The escaped text of a path, such as a symbolic link's target: [`escape`]
/// with the slashes left as the separators they are.
pub(crate) fn escape_path(raw: &[u8]) -> String {
    escape_with(raw, Also::Nothing)
}

fn escape_with(raw: &[u8], also: Also) -> String {
    let mut out = String::with_capacity(raw.len());
    for &byte in raw {
        let escaped = match byte {
            b'\\' => {
                out.push_str("\\\\");
                continue;
            },
            b'/' => also != Also::Nothing,
            b' ' => also == Also::SlashAndSpace,
            0x21..=0x7e => false,
            _ => true,
        };
        if escaped {
            let _ = write!(out, "\\x{byte:02x}");
        } else {
            out.push(char::from(byte));
        }
    }
    out
}

/// A typed path in the form paths are shown in: every component read and
/// written again, so that however a path was typed it is printed one way,
/// in printable ASCII. The slashes stay where they were.
pub(crate) fn canonical_path(typed: &str) -> String {
    typed.split('/').map(|component| escape(&unescape(component))).collect::<Vec<_>>().join("/")
}

/// Whether `haystack` holds `needle`, comparing ASCII letters without regard
/// to case and every other byte exactly.
///
/// Names are matched as bytes, not as the text they are shown as: the text
/// has `\xNN` in it, which a pattern like `xe` would match by accident.
pub(crate) fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || haystack.windows(needle.len()).any(|window| window.eq_ignore_ascii_case(needle))
}

/// The bytes a typed name stands for.
///
/// Reads `\\` as a backslash and `\xNN` as the byte with that value. A
/// backslash followed by anything else is a backslash: a name typed with
/// one in it, on a server where that is an ordinary character, means what
/// it says. Any byte can be written, a slash and a NUL included: what a
/// server makes of such a name is for the server to say.
pub(crate) fn unescape(typed: &str) -> Vec<u8> {
    let bytes = typed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' {
            match bytes.get(i + 1..) {
                Some([b'\\', ..]) => {
                    out.push(b'\\');
                    i += 2;
                    continue;
                },
                Some([b'x', hi, lo, ..]) => {
                    if let (Some(hi), Some(lo)) = (hex_digit(*hi), hex_digit(*lo)) {
                        out.push((hi << 4) | lo);
                        i += 4;
                        continue;
                    }
                },
                _ => {},
            }
        }
        out.push(b);
        i += 1;
    }
    out
}

const fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// The components of a typed path, as the bytes to look each one up by.
///
/// The path is split on `/` first and each component unescaped after, so a
/// slash written `\x2f` stays inside its component. Empty components and `.`
/// are dropped: a leading, trailing or doubled slash means nothing more.
pub(crate) fn components(path: &str) -> Vec<Vec<u8>> {
    path.split('/').filter(|c| !c.is_empty() && *c != ".").map(unescape).collect()
}

/// The local file name for a remote entry in a recursive download, or `None`
/// for a name that cannot be one path component here.
///
/// The server is not trusted, and its names become paths under the download
/// directory: `..`, an empty name or one holding a separator would be written
/// somewhere else (a zip-slip, and code execution when run as root).
///
/// On Unix the local name is the entry's own bytes, so the local tree mirrors
/// the server's and two different names never fall together. A `/` or a NUL
/// cannot be in a file name there, and an entry with one is refused.
#[cfg(unix)]
pub(crate) fn to_local(raw: &[u8]) -> Option<std::ffi::OsString> {
    use std::os::unix::ffi::OsStringExt as _;
    let unusable = raw.is_empty() || raw == b"." || raw == b".." || raw.contains(&b'/') || raw.contains(&0);
    (!unusable).then(|| std::ffi::OsString::from_vec(raw.to_vec()))
}

/// The local file name for a remote entry in a recursive download, or `None`
/// for a name that cannot be one path component here.
///
/// Off Unix a file name is Unicode text with reserved characters and
/// reserved names, so the entry is written under its [`portable`] name.
#[cfg(not(unix))]
pub(crate) fn to_local(raw: &[u8]) -> Option<std::ffi::OsString> {
    portable(raw).map(Into::into)
}

/// A file name for `raw` that is one harmless path component on Windows.
///
/// Every byte outside a small safe set is written `%NN`, so nothing the
/// server sends can separate path components (`\`, `/`), name a drive or a
/// data stream (`:`), or be a wildcard, and two different names stay
/// different. Two more things Windows does to a name are headed off the same
/// way: it drops a trailing dot or space, and it opens a device for a name
/// whose stem is `CON`, `NUL`, `COM1` and the like, whatever the extension.
#[cfg(any(not(unix), test))]
fn portable(raw: &[u8]) -> Option<String> {
    const DEVICES: [&str; 6] = ["con", "prn", "aux", "nul", "conin$", "conout$"];
    if raw.is_empty() || raw == b"." || raw == b".." {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let percent = |out: &mut String, bytes: &[u8]| {
        for byte in bytes {
            let _ = write!(out, "%{byte:02x}");
        }
    };
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c.is_alphanumeric() || " ._-()[]{}+=,;@!#$&'~^".contains(c) {
                out.push(c);
            } else {
                percent(&mut out, c.encode_utf8(&mut [0; 4]).as_bytes());
            }
        }
        percent(&mut out, chunk.invalid());
    }
    if let Some(last) = out.pop() {
        if last == '.' || last == ' ' {
            percent(&mut out, &[last as u8]);
        } else {
            out.push(last);
        }
    }
    // `COM1` to `COM9` and `LPT1` to `LPT9` are devices too: compare the
    // stem with any one trailing digit taken off.
    let stem = out.split('.').next().unwrap_or_default().trim_end().to_ascii_lowercase();
    let numbered = stem.strip_suffix(|c: char| c.is_ascii_digit()).is_some_and(|port| matches!(port, "com" | "lpt"));
    if DEVICES.contains(&stem.as_str()) || numbered {
        let first = out.remove(0);
        let mut renamed = String::with_capacity(out.len() + 3);
        percent(&mut renamed, first.encode_utf8(&mut [0; 4]).as_bytes());
        renamed.push_str(&out);
        out = renamed;
    }
    Some(out)
}

/// A local path as text to print: its bytes escaped like a remote path's on
/// Unix, where a downloaded file's name is the server's bytes and may be
/// neither UTF-8 nor safe for a terminal.
pub(crate) fn show_local(path: &std::path::Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        escape_path(path.as_os_str().as_bytes())
    }
    #[cfg(not(unix))]
    {
        crate::output::sanitize_terminal(&path.to_string_lossy())
    }
}

/// The bytes to name a remote entry by, for a local file being uploaded: its
/// own bytes on Unix, and its text as UTF-8 where file names are Unicode.
pub(crate) fn from_local(local: &std::ffi::OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        local.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        local.to_string_lossy().into_owned().into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hostile server controls the names in a listing; none of these may
    /// reach the local file system during `get -r`.
    #[test]
    fn a_name_that_is_not_one_path_component_has_no_local_name() {
        for unsafe_name in [&b""[..], b".", b".."] {
            assert_eq!(to_local(unsafe_name), None, "{unsafe_name:?}");
        }
        #[cfg(unix)]
        for unsafe_name in [&b"../etc/passwd"[..], b"sub/dir", b"/etc/cron.d/pwn", b"a\0b"] {
            assert_eq!(to_local(unsafe_name), None, "{unsafe_name:?}");
        }
        for fine in [&b"passwd"[..], b".hidden", b"...", b"file.tar.gz"] {
            assert_eq!(to_local(fine).as_deref(), Some(std::ffi::OsStr::new(std::str::from_utf8(fine).unwrap_or_default())));
        }
    }

    /// Where file names are Unicode text with reserved characters, a name is
    /// written so that it is one component and names no device.
    #[test]
    fn a_portable_name_is_one_harmless_component() {
        assert_eq!(portable(b"passwd").as_deref(), Some("passwd"));
        assert_eq!(portable(b"r\xc3\xa9sum\xc3\xa9 (1).txt").as_deref(), Some("r\u{e9}sum\u{e9} (1).txt"));
        assert_eq!(portable(b"..\\..\\evil").as_deref(), Some("..%5c..%5cevil"));
        assert_eq!(portable(b"sub/dir").as_deref(), Some("sub%2fdir"));
        assert_eq!(portable(b"C:evil").as_deref(), Some("C%3aevil"));
        assert_eq!(portable(b"file:stream").as_deref(), Some("file%3astream"));
        assert_eq!(portable(b"caf\xe9").as_deref(), Some("caf%e9"));
        assert_eq!(portable(b"100%").as_deref(), Some("100%25"));
        assert_eq!(portable(b"what?*").as_deref(), Some("what%3f%2a"));
        // A trailing dot or space would be dropped, and fall together with
        // the name that lacks it.
        assert_eq!(portable(b"name.").as_deref(), Some("name%2e"));
        assert_eq!(portable(b"name ").as_deref(), Some("name%20"));
        assert_eq!(portable(b"...").as_deref(), Some("..%2e"));
        // A device name opens the device, whatever its case or extension.
        assert_eq!(portable(b"NUL").as_deref(), Some("%4eUL"));
        assert_eq!(portable(b"con.txt").as_deref(), Some("%63on.txt"));
        assert_eq!(portable(b"COM1").as_deref(), Some("%43OM1"));
        assert_eq!(portable(b"lpt9.log").as_deref(), Some("%6cpt9.log"));
        assert_eq!(portable(b"console").as_deref(), Some("console"));
        assert_eq!(portable(b"com10").as_deref(), Some("com10"));
        assert_eq!(portable(b"com").as_deref(), Some("com"));
        for none in [&b""[..], b".", b".."] {
            assert_eq!(portable(none), None);
        }
        // Different names stay different.
        assert_ne!(portable(b"a%2fb"), portable(b"a/b"));
    }

    /// On Unix the local name is the server's bytes: two names that differ
    /// only in a byte that is not UTF-8 stay two files, and an uploaded file
    /// gets its own bytes back as its remote name.
    #[cfg(unix)]
    #[test]
    fn local_names_keep_the_bytes() {
        use std::os::unix::ffi::OsStrExt as _;
        let (a, b) = (to_local(b"caf\xe9").expect("a name"), to_local(b"caf\xe8").expect("a name"));
        assert_ne!(a, b);
        assert_eq!(a.as_bytes(), b"caf\xe9");
        assert_eq!(from_local(&a), b"caf\xe9");
        assert_eq!(show_local(std::path::Path::new(&a)), "caf\\xe9");
        // A backslash and a colon are ordinary characters here.
        assert_eq!(to_local(b"..\\x:y").expect("a name").as_bytes(), b"..\\x:y");
    }

    #[test]
    fn plain_names_are_themselves() {
        for name in ["passwd", ".bashrc", "id_rsa.pub", "a b", "~!@#$%^&*()_+{}|:<>?", "."] {
            assert_eq!(escape(name.as_bytes()), name);
            assert_eq!(unescape(name), name.as_bytes());
        }
    }

    /// Names that draw alike are listed apart, and a character that draws
    /// as nothing is listed. Each of these pairs is two different files.
    #[test]
    fn names_that_look_alike_are_listed_apart() {
        // An accented letter, precomposed and decomposed.
        assert_eq!(escape("caf\u{e9}".as_bytes()), "caf\\xc3\\xa9");
        assert_eq!(escape("cafe\u{301}".as_bytes()), "cafe\\xcc\\x81");
        // A Cyrillic a, a soft hyphen, a word joiner, a no-break space, a
        // tag character and a filler, none of which a terminal tells from
        // `passwd` or from nothing.
        assert_eq!(escape("p\u{430}sswd".as_bytes()), "p\\xd0\\xb0sswd");
        assert_eq!(escape("pass\u{ad}wd".as_bytes()), "pass\\xc2\\xadwd");
        assert_eq!(escape("pass\u{2060}wd".as_bytes()), "pass\\xe2\\x81\\xa0wd");
        assert_eq!(escape("pass\u{a0}wd".as_bytes()), "pass\\xc2\\xa0wd");
        assert_eq!(escape("safe\u{e0041}.txt".as_bytes()), "safe\\xf3\\xa0\\x81\\x81.txt");
        assert_eq!(escape("x\u{3164}".as_bytes()), "x\\xe3\\x85\\xa4");
        // Typed in its own script, a name is still its UTF-8 bytes.
        assert_eq!(unescape("\u{65e5}\u{672c}\u{8a9e}.txt"), "\u{65e5}\u{672c}\u{8a9e}.txt".as_bytes());
        assert_eq!(escape("\u{65e5}".as_bytes()), "\\xe6\\x97\\xa5");
    }

    /// A path is printed one way however it was typed.
    #[test]
    fn a_typed_path_is_shown_in_one_form() {
        for typed in ["/srv/caf\u{e9}/x", "/srv/caf\\xC3\\xA9/x", "/srv/caf\\xc3\\xa9/x"] {
            assert_eq!(canonical_path(typed), "/srv/caf\\xc3\\xa9/x");
        }
        assert_eq!(canonical_path("a/../b/"), "a/../b/");
        assert_eq!(canonical_path("."), ".");
        assert_eq!(canonical_path("my file"), "my file");
    }

    /// A pattern is matched against a name's bytes: letters without regard
    /// to case, and never against the escapes the name is shown with.
    #[test]
    fn a_pattern_is_matched_against_the_bytes() {
        assert!(contains_ignore_ascii_case(b"ID_RSA.pub", b"id_rsa"));
        assert!(contains_ignore_ascii_case(b"anything", b""));
        assert!(!contains_ignore_ascii_case(b"id", b"id_rsa"));
        // Shown as `caf\xc3\xa9`, which holds the text "xc3"; the name does not.
        assert!(!contains_ignore_ascii_case("caf\u{e9}".as_bytes(), b"xc3"));
        assert!(contains_ignore_ascii_case("caf\u{e9}.TXT".as_bytes(), "f\u{e9}.txt".as_bytes()));
    }

    /// Whatever the bytes, the escaped form reads back to them, holds no
    /// control character, and is plain text.
    #[test]
    fn every_name_round_trips() {
        let mut names: Vec<Vec<u8>> = vec![
            b"caf\xe9".to_vec(),
            b"\xff\xfe".to_vec(),
            b"a\\b".to_vec(),
            b"\\x41".to_vec(),
            b"\\".to_vec(),
            b"\\\\".to_vec(),
            b"tab\there".to_vec(),
            b"\x1b[2Jowned\r\n".to_vec(),
            b"a/b\0c".to_vec(),
            "\u{9b}31m".as_bytes().to_vec(),
            "cod\u{202e}gpj.exe".as_bytes().to_vec(),
            "zero\u{200b}width\u{feff}".as_bytes().to_vec(),
            b"trailing\\x4".to_vec(),
            Vec::new(),
        ];
        names.push((0..=255u8).collect());
        for raw in &names {
            for shown in [escape(raw), escape_typed(raw), escape_path(raw)] {
                assert_eq!(&unescape(&shown), raw, "{shown:?}");
                assert!(shown.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{shown:?}");
            }
            assert!(!escape_typed(raw).chars().any(char::is_whitespace));
            // A name is one component of a typed path, whatever it holds.
            if !raw.is_empty() && raw != b"." {
                assert_eq!(components(&format!("dir/{}", escape(raw))), [b"dir".to_vec(), raw.clone()]);
            }
        }
    }

    #[test]
    fn the_escapes_are_what_the_help_says() {
        assert_eq!(escape(b"caf\xe9.txt"), "caf\\xe9.txt");
        assert_eq!(escape(b"a\\b"), "a\\\\b");
        assert_eq!(escape(b"line\nbreak"), "line\\x0abreak");
        assert_eq!(escape(b"my file"), "my file");
        assert_eq!(escape_typed(b"my file"), "my\\x20file");
        assert_eq!(escape(b"a/b"), "a\\x2fb");
        // A right-to-left override would show `cod\u{202e}gpj.exe` as
        // `codexe.jpg`; the listing shows what is there.
        assert_eq!(escape("cod\u{202e}gpj.exe".as_bytes()), "cod\\xe2\\x80\\xaegpj.exe");
        assert_eq!(unescape("cod\\xe2\\x80\\xaegpj.exe"), "cod\u{202e}gpj.exe".as_bytes());
        assert_eq!(escape("a\u{2028}b\u{2066}c".as_bytes()), "a\\xe2\\x80\\xa8b\\xe2\\x81\\xa6c");
        assert_eq!(escape_path(b"/tmp/caf\xe9"), "/tmp/caf\\xe9");
        assert_eq!(unescape("caf\\xE9"), b"caf\xe9");
        assert_eq!(unescape("my\\x20file"), b"my file");
    }

    /// A backslash that starts no escape is a backslash.
    #[test]
    fn a_stray_backslash_is_kept() {
        assert_eq!(unescape("a\\b"), b"a\\b");
        assert_eq!(unescape("dir\\"), b"dir\\");
        assert_eq!(unescape("\\xZZ"), b"\\xZZ");
        assert_eq!(unescape("\\x4"), b"\\x4");
    }

    #[test]
    fn a_path_is_split_before_it_is_unescaped() {
        assert_eq!(components("/etc//passwd"), [b"etc".to_vec(), b"passwd".to_vec()]);
        assert_eq!(components("./a/./b/"), [b"a".to_vec(), b"b".to_vec()]);
        assert_eq!(components("dir/caf\\xe9"), [b"dir".to_vec(), b"caf\xe9".to_vec()]);
        // An escaped slash is part of the name, which is how a path can be
        // sent as one LOOKUP.
        assert_eq!(components("etc\\x2fshadow"), [b"etc/shadow".to_vec()]);
        assert_eq!(components("a/../b"), [b"a".to_vec(), b"..".to_vec(), b"b".to_vec()]);
        assert_eq!(components("/"), Vec::<Vec<u8>>::new());
    }
}
