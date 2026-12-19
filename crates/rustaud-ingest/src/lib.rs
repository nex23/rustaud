//! Artifact ingestion from the filesystem and Git history via `gix` (gitoxide).
//!
//! Using `gix` ensures pure-Rust Git repository inspection with zero external
//! C dependencies (`libgit2`).

use std::path::{Path, PathBuf};

use rustaud_core::SourceFile;
use thiserror::Error;

/// Errors raised while discovering or reading repository artifacts.
#[derive(Debug, Error)]
pub enum IngestError {
    /// Failed to read a file from the working tree.
    #[error("failed to read file `{path}`: {source}")]
    Io {
        /// File path that failed to load.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to open a Git repository using `gix`.
    #[error("failed to open git repository at `{path}`: {message}")]
    GitOpen {
        /// Repository path.
        path: PathBuf,
        /// Diagnostic message from `gix`.
        message: String,
    },
}

/// Configuration controlling repository ingestion scope.
#[derive(Debug, Clone)]
pub struct IngestConfig {
    /// Root path of the repository or directory to scan.
    pub root: PathBuf,
    /// Maximum file size in bytes to load into memory.
    pub max_file_size_bytes: usize,
    /// Whether to inspect historical Git commits via `gix`.
    pub scan_git_history: bool,
    /// Optional limit on the number of commits scanned from history.
    pub max_commits: Option<usize>,
}

impl IngestConfig {
    /// Builds a default ingestion configuration for `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            max_file_size_bytes: 2 * 1024 * 1024,
            scan_git_history: false,
            max_commits: None,
        }
    }
}

/// Discovers and opens a Git repository at `path` using pure-Rust `gix`.
pub fn discover_git_repo(path: &Path) -> Result<gix::Repository, IngestError> {
    gix::discover(path).map_err(|err| IngestError::GitOpen {
        path: path.to_path_buf(),
        message: err.to_string(),
    })
}

/// Loads working-tree artifacts according to [`IngestConfig`].
///
/// Full recursive directory walking and Git diff streaming will be implemented
/// in the next milestone; this scaffold validates single-file loading cleanly.
pub fn ingest_artifacts(config: &IngestConfig) -> Result<Vec<SourceFile>, IngestError> {
    if config.root.is_file() {
        let content = std::fs::read_to_string(&config.root).map_err(|source| IngestError::Io {
            path: config.root.clone(),
            source,
        })?;
        let display_path = config.root.to_string_lossy().into_owned();
        return Ok(vec![SourceFile::from_working_tree(display_path, content)]);
    }

    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_sets_sane_limits() {
        let cfg = IngestConfig::new(".");
        assert_eq!(cfg.max_file_size_bytes, 2 * 1024 * 1024);
        assert!(!cfg.scan_git_history);
    }
}
