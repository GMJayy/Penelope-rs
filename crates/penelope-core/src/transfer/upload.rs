//! Preparation of upload payloads (local files, folders, URLs) on the worker pool.

use std::io::Write;
use std::path::{Path, PathBuf};

use flate2::write::GzEncoder;
use flate2::Compression;

use crate::config::Options;
use crate::error::{Error, Result};
use crate::session::UploadFile;
use crate::transfer::url::{fetch_url, sanitize_filename};

use crate::util::rand_alpha;

/// Maximum total bytes prepared for one upload batch (256 MiB).
pub const MAX_UPLOAD_TOTAL: usize = 256 * 1024 * 1024;

/// Apply the `upload_random_suffix` naming convention, mirroring Python
/// `f"{stem}-{rand(8)}{suffix}"` for files and `f"{name}-{rand(8)}"` for
/// folder archives.
pub fn apply_random_suffix(filename: &str, is_archive: bool) -> Result<String> {
    if !is_archive {
        let stem = match filename.rfind('.') {
            Some(pos) if pos > 0 => &filename[..pos],
            _ => filename,
        };
        let suffix = match filename.rfind('.') {
            Some(pos) if pos > 0 => &filename[pos..],
            _ => "",
        };
        return Ok(format!("{}-{}{}", stem, rand_alpha(8)?, suffix));
    }
    // Archives keep their extension so target-side extraction still works.
    let stem = filename
        .strip_suffix(".tar.gz")
        .or_else(|| filename.strip_suffix(".tgz"))
        .unwrap_or(filename);
    Ok(format!("{}-{}.tar.gz", stem, rand_alpha(8)?))
}

/// Prepare all upload items into memory. Runs on a worker thread.
pub fn prepare_upload_items(items: &[String], options: &Options) -> Result<Vec<UploadFile>> {
    let mut out = Vec::new();
    let mut total = 0usize;
    for item in items {
        let lower = item.to_ascii_lowercase();
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("ftp://")
        {
            let downloaded = fetch_url(item, options)?;
            total += downloaded.data.len();
            if total > MAX_UPLOAD_TOTAL {
                return Err(Error::Transfer(
                    "upload batch exceeds size limit".to_string(),
                ));
            }
            out.push(UploadFile {
                filename: apply_random_suffix(
                    &sanitize_filename(&downloaded.filename, "download"),
                    false,
                )?,
                data: downloaded.data,
                is_archive: false,
            });
            continue;
        }
        let paths = expand_local(item)?;
        if paths.is_empty() {
            return Err(Error::Transfer(format!(
                "no such file or directory: {item}"
            )));
        }
        for path in paths {
            if path.is_dir() {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "folder".to_string());
                let data = pack_directory(&path, &name)?;
                total += data.len();
                if total > MAX_UPLOAD_TOTAL {
                    return Err(Error::Transfer(
                        "upload batch exceeds size limit".to_string(),
                    ));
                }
                out.push(UploadFile {
                    filename: if options.upload_random_suffix {
                        apply_random_suffix(&format!("{}.tar.gz", name), true)?
                    } else {
                        format!("{}.tar.gz", name)
                    },
                    data,
                    is_archive: true,
                });
            } else {
                let data = std::fs::read(&path)?;
                total += data.len();
                if total > MAX_UPLOAD_TOTAL {
                    return Err(Error::Transfer(
                        "upload batch exceeds size limit".to_string(),
                    ));
                }
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "file".to_string());
                let sanitized = sanitize_filename(&name, "file");
                let final_name = if options.upload_random_suffix {
                    apply_random_suffix(&sanitized, false)?
                } else {
                    sanitized
                };
                out.push(UploadFile {
                    filename: final_name,
                    data,
                    is_archive: false,
                });
            }
        }
    }
    Ok(out)
}

fn expand_local(item: &str) -> Result<Vec<PathBuf>> {
    if item.contains('*') || item.contains('?') || item.contains('[') {
        let entries =
            glob::glob(item).map_err(|e| Error::Transfer(format!("invalid glob '{item}': {e}")))?;
        let mut paths = Vec::new();
        for entry in entries.flatten() {
            paths.push(entry);
        }
        return Ok(paths);
    }
    let path = PathBuf::from(item);
    if path.exists() {
        Ok(vec![path])
    } else {
        Ok(Vec::new())
    }
}

fn pack_directory(path: &Path, prefix: &str) -> Result<Vec<u8>> {
    let encoder = GzEncoder::new(Vec::new(), Compression::new(6));
    let mut builder = tar::Builder::new(encoder);
    append_dir_recursive(&mut builder, path, prefix, 0)?;
    let encoder = builder
        .into_inner()
        .map_err(|e| Error::Transfer(format!("tar finalize failed: {e}")))?;
    let bytes = encoder
        .finish()
        .map_err(|e| Error::Transfer(format!("gzip finalize failed: {e}")))?;
    Ok(bytes)
}

fn append_dir_recursive<W: Write>(
    builder: &mut tar::Builder<W>,
    dir: &Path,
    prefix: &str,
    depth: usize,
) -> Result<()> {
    if depth > 32 {
        return Err(Error::Transfer("directory nesting too deep".to_string()));
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for path in entries {
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        let rel = format!("{}/{}", prefix, name);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            builder
                .append_dir(&rel, &path)
                .map_err(|e| Error::Transfer(format!("tar append dir failed: {e}")))?;
            append_dir_recursive(builder, &path, &rel, depth + 1)?;
        } else if meta.is_file() {
            builder
                .append_path_with_name(&path, &rel)
                .map_err(|e| Error::Transfer(format!("tar append file failed: {e}")))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_directory_into_tar_gz() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join("folder");
        std::fs::create_dir_all(&sub).expect("mkdir");
        std::fs::write(sub.join("a.txt"), b"hello").expect("write");
        let data = pack_directory(&sub, "folder").expect("pack");
        let mut decoder = flate2::read::GzDecoder::new(&data[..]);
        let mut archive = tar::Archive::new(&mut decoder);
        let names: Vec<String> = archive
            .entries()
            .expect("entries")
            .filter_map(|e| e.ok())
            .filter_map(|e| e.path().ok().map(|p| p.display().to_string()))
            .collect();
        assert!(names.iter().any(|n| n.contains("folder/a.txt")));
    }

    #[test]
    fn random_suffix_preserves_extension() {
        let name = apply_random_suffix("shell.php", false).expect("suffix");
        assert!(name.starts_with("shell-") && name.ends_with(".php"));
        assert_eq!(name.len(), "shell-".len() + 8 + ".php".len());
        let arc = apply_random_suffix("folder.tar.gz", true).expect("suffix");
        assert!(arc.starts_with("folder-") && arc.ends_with(".tar.gz"));
        let noext = apply_random_suffix("data", false).expect("suffix");
        assert!(noext.starts_with("data-"));
    }

    #[test]
    fn expands_globs() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("one.txt"), b"1").expect("write");
        std::fs::write(dir.path().join("two.txt"), b"2").expect("write");
        let pattern = dir.path().join("*.txt").display().to_string();
        let paths = expand_local(&pattern).expect("glob");
        assert_eq!(paths.len(), 2);
    }
}
