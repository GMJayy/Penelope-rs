//! Extraction of base64 downloads produced on the target.

use std::path::{Path, PathBuf};

use base64::Engine;
use flate2::read::GzDecoder;

use crate::config::Options;
use crate::error::{Error, Result};
use crate::transfer::upload::MAX_UPLOAD_TOTAL;
use crate::transfer::url::sanitize_filename;

/// Decode base64 text, ignoring whitespace.
pub fn decode_base64(text: &str) -> Result<Vec<u8>> {
    let filtered: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(&filtered)
        .map_err(|e| Error::Transfer(format!("invalid base64 from target: {e}")))
}

/// Decode a download and extract it into `dest`.
///
/// Unix downloads are `tar.gz` archives encoded with base64. Windows downloads
/// are either a zip archive (folder download) or a single file encoded with
/// base64.
pub fn extract_download(
    _options: &Options,
    base64_text: &str,
    dest: &Path,
    windows: bool,
    items: &[String],
) -> Result<Vec<PathBuf>> {
    // 3.2.8/N4: reject oversize payloads BEFORE allocating the decoded
    // copies. base64 is 4/3 of the binary size; allow a 5% margin for line
    // wrapping (\n per 76 chars) so a full-size payload is not rejected.
    let raw_cap = MAX_UPLOAD_TOTAL / 3 * 4;
    if base64_text.len() > raw_cap + raw_cap / 20 {
        return Err(Error::Transfer("download exceeds size limit".to_string()));
    }
    let data = decode_base64(base64_text)?;
    if data.is_empty() {
        return Err(Error::Transfer("target returned no data".to_string()));
    }
    if data.len() > MAX_UPLOAD_TOTAL {
        return Err(Error::Transfer("download exceeds size limit".to_string()));
    }
    std::fs::create_dir_all(dest)?;
    if windows && data.len() > 4 && &data[..2] == b"PK" {
        return crate::transfer::windows::extract_windows_zip(&data, dest);
    }
    if windows {
        let name = items
            .first()
            .map(|p| p.rsplit(['/', '\\']).next().unwrap_or(p))
            .map(|n| sanitize_filename(n, "download"))
            .unwrap_or_else(|| "download".to_string());
        let out_path = dest.join(name);
        std::fs::write(&out_path, &data)?;
        return Ok(vec![out_path]);
    }
    extract_archive_bytes(&data, dest)
}

/// Extract a raw tar.gz archive into `dest` with safe traversal rules.
pub fn extract_archive_bytes(data: &[u8], dest: &Path) -> Result<Vec<PathBuf>> {
    let decoder = GzDecoder::new(data);
    let mut archive = tar::Archive::new(decoder);
    let mut files = Vec::new();
    for entry in archive
        .entries()
        .map_err(|e| Error::Transfer(format!("cannot read archive: {e}")))?
    {
        let mut entry = entry.map_err(|e| Error::Transfer(format!("bad archive entry: {e}")))?;
        let path = entry
            .path()
            .map_err(|e| Error::Transfer(format!("bad archive path: {e}")))?
            .into_owned();
        // Reject absolute paths and parent traversal explicitly.
        if !safe_entry_path(&path) {
            continue;
        }
        let is_dir = entry.header().entry_type().is_dir();
        let unpacked = entry
            .unpack_in(dest)
            .map_err(|e| Error::Transfer(format!("extract failed: {e}")))?;
        if unpacked && !is_dir {
            files.push(dest.join(&path));
        }
    }
    Ok(files)
}

/// Whether an archive entry path stays inside the extraction root.
pub fn safe_entry_path(path: &Path) -> bool {
    !path.is_absolute()
        && !path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_archive() -> String {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            let mut header = tar::Header::new_gnu();
            header.set_size(5);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "dir/file.txt", &b"hello"[..])
                .expect("append");
            builder.finish().expect("finish");
        }
        let bytes = gz.finish().expect("gz");
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    #[test]
    fn extracts_tar_gz_base64() {
        let dest = tempfile::tempdir().expect("tempdir");
        let text = make_archive();
        let files = extract_download(
            &crate::config::Options::new(false).expect("options"),
            &text,
            dest.path(),
            false,
            &[],
        )
        .expect("extract");
        assert_eq!(files.len(), 1);
        assert_eq!(std::fs::read_to_string(&files[0]).expect("read"), "hello");
    }

    #[test]
    fn rejects_traversal_paths() {
        assert!(safe_entry_path(Path::new("dir/file.txt")));
        assert!(!safe_entry_path(Path::new("../escape.txt")));
        assert!(!safe_entry_path(Path::new("/etc/passwd")));
        assert!(!safe_entry_path(Path::new("a/../../b")));
    }
    #[test]
    fn decodes_base64_with_whitespace() {
        assert_eq!(decode_base64("aGVs\nbG8=").expect("decode"), b"hello");
        assert!(decode_base64("!!").is_err());
    }
}
