use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use crate::error::PqcError;
use crate::format::read_up_to;
use crate::fs as pqc_fs;

const MAX_INDEX_BYTES: usize = 1024 * 1024;

/// Returns the default global key index path (`~/.pqc/keys.json`).
pub fn default_index_path() -> Result<PathBuf, PqcError> {
    #[cfg(windows)]
    let home = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME"));
    #[cfg(not(windows))]
    let home = env::var_os("HOME");

    let home = home.ok_or_else(|| {
        PqcError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Could not determine home directory for ~/.pqc/keys.json",
        ))
    })?;
    Ok(PathBuf::from(home).join(".pqc").join("keys.json"))
}

/// Extracts the plain key name segment from a keygen output prefix.
pub fn key_name_from_prefix(out_prefix: &Path) -> Result<String, PqcError> {
    let name = out_prefix.file_name().ok_or_else(|| {
        PqcError::Usage(format!(
            "Key output prefix must end with a file name: {}",
            out_prefix.display()
        ))
    })?;
    name.to_str()
        .map(str::to_owned)
        .ok_or_else(|| PqcError::Usage("Key name must be valid UTF-8.".to_owned()))
}

/// Resolves the directory string stored in the index (absolute when possible, without `\\?\`).
pub fn key_dir_display(out_prefix: &Path) -> Result<String, PqcError> {
    let parent = pqc_fs::parent_dir(out_prefix);
    let abs = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    let s = abs.to_string_lossy();
    #[cfg(windows)]
    let cleaned = s.strip_prefix(r"\\?\").unwrap_or(&s);
    #[cfg(not(windows))]
    let cleaned = s.as_ref();
    Ok(cleaned.to_owned())
}

/// Resolves `keygen` output prefix from `--out <name>` and optional `--dir <folder>`.
pub fn resolve_cli_keygen_prefix(out: &Path, dir: Option<&Path>) -> Result<PathBuf, PqcError> {
    match dir {
        None => Ok(out.to_path_buf()),
        Some(folder) => {
            if folder.as_os_str().is_empty() || !folder.is_dir() {
                return Err(PqcError::Usage(format!(
                    "Key directory does not exist: {}",
                    folder.display()
                )));
            }
            let raw = out
                .to_str()
                .ok_or_else(|| PqcError::Usage("Key name must be valid UTF-8.".to_owned()))?;
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.contains(['/', '\\', '\0']) {
                return Err(PqcError::Usage(
                    "With --dir, --out must be a plain key name without path separators."
                        .to_owned(),
                ));
            }
            let mut comps = Path::new(trimmed).components();
            if !matches!(
                (comps.next(), comps.next()),
                (Some(Component::Normal(_)), None)
            ) {
                return Err(PqcError::Usage(
                    "With --dir, --out must be a plain key name (not '.' or '..').".to_owned(),
                ));
            }
            Ok(folder.join(trimmed))
        }
    }
}

/// Loads the key index map `{ key_name: directory }`; returns an empty map if missing.
pub fn load_index(index_path: &Path) -> Result<BTreeMap<String, String>, PqcError> {
    if !pqc_fs::entry_exists(index_path) {
        return Ok(BTreeMap::new());
    }
    let mut file = File::open(index_path)?;
    let mut buf = vec![0u8; MAX_INDEX_BYTES + 1];
    let n = read_up_to(&mut file, &mut buf)?;
    if n > MAX_INDEX_BYTES {
        return Err(PqcError::Format(format!(
            "Key index exceeds maximum size of {MAX_INDEX_BYTES} bytes: {}",
            index_path.display()
        )));
    }
    let text = std::str::from_utf8(&buf[..n])
        .map_err(|_| PqcError::Format("Key index is not valid UTF-8.".to_owned()))?;
    parse_index_json(text)
}

/// Serializes the key index map as a pretty-printed flat JSON object.
pub fn format_index_json(map: &BTreeMap<String, String>) -> String {
    if map.is_empty() {
        return "{}".to_owned();
    }
    let mut out = String::from("{\n");
    for (idx, (name, dir)) in map.iter().enumerate() {
        out.push_str("  \"");
        escape_json_str(name, &mut out);
        out.push_str("\": \"");
        escape_json_str(dir, &mut out);
        out.push('"');
        if idx + 1 < map.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push('}');
    out
}

/// Atomically writes the key index map to `index_path`, creating parent dirs if needed.
pub fn save_index(index_path: &Path, map: &BTreeMap<String, String>) -> Result<(), PqcError> {
    let parent = pqc_fs::parent_dir(index_path);
    fs::create_dir_all(parent)?;
    let json = format_index_json(map);
    let mut temp = pqc_fs::create_temp_in_parent(index_path)?;
    pqc_fs::set_private_permissions(temp.as_file())?;
    temp.write_all(json.as_bytes())?;
    temp.write_all(b"\n")?;
    temp.flush()?;
    temp.as_file().sync_all()?;
    pqc_fs::persist_temp_file(temp, index_path, true)
}

/// Rejects `key_name` if it already exists in `index_path` (case-insensitive on Windows).
pub fn ensure_key_name_available(index_path: &Path, key_name: &str) -> Result<(), PqcError> {
    let map = load_index(index_path)?;
    if let Some((existing_name, existing_dir)) = find_entry(&map, key_name) {
        return Err(PqcError::Usage(format!(
            "Key name '{existing_name}' already exists in {existing_dir}. Choose a different name or remove the old entry from {}.",
            index_path.display()
        )));
    }
    Ok(())
}

/// Records `key_name -> dir` in `index_path` after rejecting duplicate names.
pub fn register_key(index_path: &Path, key_name: &str, dir: &str) -> Result<(), PqcError> {
    let mut map = load_index(index_path)?;
    if let Some((existing_name, existing_dir)) = find_entry(&map, key_name) {
        return Err(PqcError::Usage(format!(
            "Key name '{existing_name}' already exists in {existing_dir}. Choose a different name or remove the old entry from {}.",
            index_path.display()
        )));
    }
    map.insert(key_name.to_owned(), dir.to_owned());
    save_index(index_path, &map)
}

/// Removes an entry from `index_path` only (does not delete `.pub` / `.key` files on disk).
pub fn remove_key(index_path: &Path, key_name: &str) -> Result<bool, PqcError> {
    let mut map = load_index(index_path)?;
    let removed = map.remove(key_name).is_some();
    if removed {
        save_index(index_path, &map)?;
    }
    Ok(removed)
}

/// Returns `true` if both `<dir>/<name>.pub` and `<dir>/<name>.key` exist on disk.
pub fn key_files_exist(key_name: &str, dir: &str) -> bool {
    let base = Path::new(dir).join(key_name);
    let mut pub_os = base.as_os_str().to_os_string();
    pub_os.push(".pub");
    let mut key_os = base.as_os_str().to_os_string();
    key_os.push(".key");
    pqc_fs::entry_exists(Path::new(&pub_os)) && pqc_fs::entry_exists(Path::new(&key_os))
}

fn find_entry<'a>(map: &'a BTreeMap<String, String>, key_name: &str) -> Option<(&'a str, &'a str)> {
    #[cfg(windows)]
    {
        let needle = key_name.to_lowercase();
        map.iter()
            .find(|(k, _)| k.to_lowercase() == needle)
            .map(|(k, v)| (k.as_str(), v.as_str()))
    }
    #[cfg(not(windows))]
    {
        map.get_key_value(key_name)
            .map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

fn escape_json_str(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r"\\"),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, r"\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

fn parse_index_json(input: &str) -> Result<BTreeMap<String, String>, PqcError> {
    let mut p = JsonParser::new(input);
    p.skip_ws();
    p.expect_byte(b'{')?;
    p.skip_ws();

    let mut map = BTreeMap::new();
    if p.peek_byte() == Some(b'}') {
        p.pos += 1;
        p.skip_ws();
        if p.peek_byte().is_some() {
            return Err(PqcError::Format(
                "Key index contains trailing characters.".to_owned(),
            ));
        }
        return Ok(map);
    }

    loop {
        p.skip_ws();
        let key = p.parse_string()?;
        p.skip_ws();
        p.expect_byte(b':')?;
        p.skip_ws();
        let val = p.parse_string()?;
        if map.insert(key, val).is_some() {
            return Err(PqcError::Format(
                "Key index contains duplicate key names.".to_owned(),
            ));
        }
        p.skip_ws();
        match p.peek_byte() {
            Some(b',') => p.pos += 1,
            Some(b'}') => {
                p.pos += 1;
                break;
            }
            _ => {
                return Err(PqcError::Format(
                    "Key index JSON expected ',' or '}'.".to_owned(),
                ));
            }
        }
    }

    p.skip_ws();
    if p.peek_byte().is_some() {
        return Err(PqcError::Format(
            "Key index contains trailing characters.".to_owned(),
        ));
    }
    Ok(map)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek_byte(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek_byte(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), PqcError> {
        if self.peek_byte() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(PqcError::Format(format!(
                "Invalid key index JSON: expected '{}'.",
                char::from(expected)
            )))
        }
    }

    fn next_byte(&mut self) -> Result<u8, PqcError> {
        let b = self
            .peek_byte()
            .ok_or_else(|| PqcError::Format("Truncated string in key index JSON.".to_owned()))?;
        self.pos += 1;
        Ok(b)
    }

    fn parse_hex4(&mut self) -> Result<u16, PqcError> {
        let mut val = 0u16;
        for _ in 0..4 {
            let b = self.next_byte()?;
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => {
                    return Err(PqcError::Format(
                        "Invalid unicode escape in key index JSON.".to_owned(),
                    ));
                }
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, PqcError> {
        self.expect_byte(b'"')?;
        let mut raw = Vec::new();
        loop {
            let b = self.next_byte()?;
            match b {
                b'"' => {
                    return String::from_utf8(raw).map_err(|_| {
                        PqcError::Format("Invalid UTF-8 string in key index JSON.".to_owned())
                    });
                }
                b'\\' => {
                    let esc = self.next_byte()?;
                    match esc {
                        b'"' => raw.push(b'"'),
                        b'\\' => raw.push(b'\\'),
                        b'/' => raw.push(b'/'),
                        b'b' => raw.push(0x08),
                        b'f' => raw.push(0x0c),
                        b'n' => raw.push(b'\n'),
                        b'r' => raw.push(b'\r'),
                        b't' => raw.push(b'\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&code) {
                                self.expect_byte(b'\\')?;
                                self.expect_byte(b'u')?;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(PqcError::Format(
                                        "Invalid surrogate pair in key index JSON.".to_owned(),
                                    ));
                                }
                                let cp = 0x1_0000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                char::from_u32(cp)
                            } else {
                                char::from_u32(u32::from(code))
                            }
                            .ok_or_else(|| {
                                PqcError::Format(
                                    "Invalid unicode scalar in key index JSON.".to_owned(),
                                )
                            })?;
                            let mut enc = [0u8; 4];
                            raw.extend_from_slice(ch.encode_utf8(&mut enc).as_bytes());
                        }
                        _ => {
                            return Err(PqcError::Format(
                                "Invalid escape sequence in key index JSON.".to_owned(),
                            ));
                        }
                    }
                }
                0x00..=0x1f => {
                    return Err(PqcError::Format(
                        "Unescaped control character in key index JSON.".to_owned(),
                    ));
                }
                other => raw.push(other),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn json_round_trip_handles_windows_paths_quotes_and_unicode() {
        let mut map = BTreeMap::new();
        map.insert(
            "alice".to_owned(),
            r"D:\my keys\folder (1)\日本語".to_owned(),
        );
        map.insert("quote\"key".to_owned(), r"C:\a\b\c".to_owned());

        let json = format_index_json(&map);
        assert_eq!(parse_index_json(&json).unwrap(), map);
        assert_eq!(format_index_json(&BTreeMap::new()), "{}");
        assert!(parse_index_json(" { } ").unwrap().is_empty());

        // Reject malformed JSON without panicking.
        for bad in [
            "",
            "[]",
            "{\"a\": 1}",
            "{\"a\": \"b\",}",
            "{\"a\": \"b\", \"a\": \"c\"}",
            "{\"a\": \"b\"} trailing",
            "{\"a\": \"\\uD800\"}",
            "{\"a\": \"line\nbreak\"}",
        ] {
            assert!(matches!(parse_index_json(bad), Err(PqcError::Format(_))));
        }
    }

    #[test]
    fn register_duplicate_rejection_and_remove_work_cleanly() {
        let dir = tempdir().unwrap();
        let idx = dir.path().join(".pqc").join("keys.json");

        assert!(load_index(&idx).unwrap().is_empty());
        register_key(&idx, "mykey", r"D:\folder_a").unwrap();
        register_key(&idx, "work", r"D:\folder_b").unwrap();

        let err = ensure_key_name_available(&idx, "mykey").unwrap_err();
        assert!(matches!(err, PqcError::Usage(_)));
        assert!(register_key(&idx, "mykey", r"D:\folder_c").is_err());

        #[cfg(windows)]
        assert!(ensure_key_name_available(&idx, "MYKEY").is_err());

        let loaded = load_index(&idx).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(
            loaded.get("mykey").map(String::as_str),
            Some(r"D:\folder_a")
        );

        assert!(remove_key(&idx, "mykey").unwrap());
        assert!(!remove_key(&idx, "mykey").unwrap());
        assert!(ensure_key_name_available(&idx, "mykey").is_ok());
    }

    #[test]
    fn resolve_cli_keygen_prefix_supports_optional_dir() {
        let dir = tempdir().unwrap();
        assert_eq!(
            resolve_cli_keygen_prefix(Path::new("mykey"), None).unwrap(),
            PathBuf::from("mykey")
        );
        assert_eq!(
            resolve_cli_keygen_prefix(Path::new("mykey"), Some(dir.path())).unwrap(),
            dir.path().join("mykey")
        );
        for bad in ["", ".", "..", "sub/mykey", "sub\\mykey"] {
            assert!(matches!(
                resolve_cli_keygen_prefix(Path::new(bad), Some(dir.path())),
                Err(PqcError::Usage(_))
            ));
        }
        assert!(matches!(
            resolve_cli_keygen_prefix(Path::new("mykey"), Some(&dir.path().join("missing"))),
            Err(PqcError::Usage(_))
        ));
    }
}
