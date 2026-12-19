//! Artifact ingestion from the filesystem and Git history via `gix` (gitoxide).
//!
//! Using `gix` ensures pure-Rust Git repository inspection with zero external
//! C dependencies (`libgit2`).

pub mod fs;
pub mod git;

use std::path::PathBuf;

use rustaud_core::SourceFile;
use thiserror::Error;

pub use crate::fs::ingest_filesystem;
pub use crate::git::{discover_git_repo, ingest_git_history};

/// Shareable source artifact extracted from the working tree or Git history.
pub type SourceArtifact = SourceFile;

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

    /// Failed while walking Git commit history or reading commit trees/blobs.
    #[error("failed to read git history: {message}")]
    GitHistory {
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
    /// Whether missing Git metadata should return an error instead of degrading cleanly.
    pub require_git: bool,
}

impl IngestConfig {
    /// Builds a default ingestion configuration for `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            max_file_size_bytes: 2 * 1024 * 1024,
            scan_git_history: true,
            max_commits: None,
            require_git: false,
        }
    }
}

/// Loads working-tree artifacts and, when enabled, Git commit diffs according to [`IngestConfig`].
pub fn ingest_artifacts(config: &IngestConfig) -> Result<Vec<SourceArtifact>, IngestError> {
    let mut artifacts = ingest_filesystem(config)?;

    if config.scan_git_history {
        let mut git_artifacts = ingest_git_history(config)?;
        artifacts.append(&mut git_artifacts);
    }

    Ok(artifacts)
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn default_config_sets_sane_limits() {
        let cfg = IngestConfig::new(".");
        assert_eq!(cfg.max_file_size_bytes, 2 * 1024 * 1024);
        assert!(cfg.scan_git_history);
        assert!(!cfg.require_git);
    }

    #[test]
    fn filesystem_ingest_respects_gitignore_and_skips_binaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();

        // Initialize minimal git repo so `.gitignore` rules are always evaluated by `ignore`.
        std::fs::create_dir_all(root.join(".git"))?;
        std::fs::write(root.join(".gitignore"), "ignored.txt\n")?;
        std::fs::write(root.join("keep.rs"), "fn main() {}\n")?;
        std::fs::write(root.join("ignored.txt"), "should not appear\n")?;
        std::fs::write(root.join("blob.bin"), [0x89, 0x50, 0x00, 0x4E, 0x47])?;

        let mut cfg = IngestConfig::new(root);
        cfg.scan_git_history = false;

        let artifacts = ingest_artifacts(&cfg)?;
        let paths: Vec<&str> = artifacts.iter().map(|a| a.path.as_ref()).collect();

        assert!(paths.contains(&"keep.rs"));
        assert!(!paths.contains(&"ignored.txt"));
        assert!(!paths.contains(&"blob.bin"));
        assert!(!paths.iter().any(|p| p.starts_with(".git/")));
        Ok(())
    }

    #[test]
    fn non_git_directory_degrades_gracefully() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        std::fs::write(temp.path().join("hello.txt"), "hello world\n")?;

        let cfg = IngestConfig::new(temp.path());
        let artifacts = ingest_artifacts(&cfg)?;
        assert_eq!(artifacts.len(), 1);
        assert!(artifacts[0].git_commit.is_none());

        let mut strict = IngestConfig::new(temp.path());
        strict.require_git = true;
        assert!(ingest_git_history(&strict).is_err());
        Ok(())
    }

    #[test]
    fn git_history_extracts_real_commits_with_sha() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();

        let status = Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(root)
            .output()?;
        assert!(status.status.success());

        Command::new("git")
            .args(["config", "user.name", "Test User"])
            .current_dir(root)
            .output()?;
        Command::new("git")
            .args(["config", "user.email", "test@example.com"])
            .current_dir(root)
            .output()?;

        std::fs::write(root.join("config.env"), "SECRET_V1=alpha\n")?;
        Command::new("git")
            .args(["add", "config.env"])
            .current_dir(root)
            .output()?;
        Command::new("git")
            .args(["commit", "-m", "first commit"])
            .current_dir(root)
            .output()?;

        std::fs::write(root.join("config.env"), "SECRET_V2=beta\n")?;
        Command::new("git")
            .args(["add", "config.env"])
            .current_dir(root)
            .output()?;
        Command::new("git")
            .args(["commit", "-m", "second commit"])
            .current_dir(root)
            .output()?;

        let mut cfg = IngestConfig::new(root);
        cfg.max_commits = Some(1);
        let limited = ingest_git_history(&cfg)?;
        assert_eq!(limited.len(), 1);
        assert!(limited[0].git_commit.is_some());
        assert!(limited[0].as_str().contains("SECRET_V2=beta"));

        cfg.max_commits = None;
        let all = ingest_git_history(&cfg)?;
        assert_eq!(all.len(), 2);
        assert!(all.iter().all(|a| a.git_commit.is_some()));
        Ok(())
    }
}
