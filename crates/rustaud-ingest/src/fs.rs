//! Parallel working-tree artifact discovery respecting `.gitignore`.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ignore::WalkBuilder;
use rayon::prelude::*;

use crate::{IngestConfig, IngestError, SourceArtifact};

/// Maximum prefix size inspected when checking for NUL bytes (binary heuristic).
const BINARY_SNIFF_BYTES: usize = 8192;

/// Returns `true` if `bytes` appear to contain binary data (NUL byte in prefix).
#[must_use]
pub fn is_likely_binary(bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(BINARY_SNIFF_BYTES)];
    prefix.contains(&0)
}

/// Normalizes a path relative to `root` using forward slashes.
#[must_use]
pub fn normalize_relative_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

/// Walks `config.root` respecting `.gitignore`, skipping hidden directories (e.g. `.git/`),
/// binary files, and files larger than `config.max_file_size_bytes`, reading contents in
/// parallel via `rayon`.
pub fn ingest_filesystem(config: &IngestConfig) -> Result<Vec<SourceArtifact>, IngestError> {
    if config.root.is_file() {
        let label = config.root.file_name().map_or_else(
            || config.root.to_string_lossy().into_owned(),
            |n| n.to_string_lossy().into_owned(),
        );
        return Ok(
            read_text_artifact(&config.root, label, config.max_file_size_bytes)?
                .into_iter()
                .collect(),
        );
    }

    let mut paths: Vec<PathBuf> = Vec::new();
    let walker = WalkBuilder::new(&config.root)
        .hidden(true)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .build();

    for entry in walker.flatten() {
        if entry.file_type().is_some_and(|ft| ft.is_file()) {
            paths.push(entry.into_path());
        }
    }

    let artifacts: Vec<SourceArtifact> = paths
        .par_iter()
        .filter_map(|path| {
            let rel_path = normalize_relative_path(&config.root, path);
            read_text_artifact(path, rel_path, config.max_file_size_bytes)
                .ok()
                .flatten()
        })
        .collect();

    Ok(artifacts)
}

/// Reads a single file as UTF-8 text if it is non-binary and within `max_bytes`.
fn read_text_artifact(
    path: &Path,
    relative_path: String,
    max_bytes: usize,
) -> Result<Option<SourceArtifact>, IngestError> {
    let metadata = std::fs::metadata(path).map_err(|source| IngestError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.len() as usize > max_bytes {
        return Ok(None);
    }

    let mut file = File::open(path).map_err(|source| IngestError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)
        .map_err(|source| IngestError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    if is_likely_binary(&bytes) {
        return Ok(None);
    }

    let Ok(text) = String::from_utf8(bytes) else {
        return Ok(None);
    };

    Ok(Some(SourceArtifact {
        path: Arc::from(relative_path),
        content: Arc::from(text),
        git_commit: None,
    }))
}
