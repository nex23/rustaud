//! Pure-Rust Git history ingestion powered by `gix` (gitoxide).
//!
//! Avoids any dependency on `libgit2` or C toolchains.

use std::path::Path;
use std::sync::Arc;

use gix::bstr::ByteSlice;
use gix::object::tree::diff::Action;
use gix::object::tree::diff::Change;

use crate::fs::is_likely_binary;
use crate::{IngestConfig, IngestError, SourceArtifact};

/// Discovers and opens a Git repository at `path` using pure-Rust `gix`.
pub fn discover_git_repo(path: &Path) -> Result<gix::Repository, IngestError> {
    gix::discover(path).map_err(|err| IngestError::GitOpen {
        path: path.to_path_buf(),
        message: err.to_string(),
    })
}

/// Scans commit history reachable from `HEAD`, extracting added or modified UTF-8
/// blobs for each commit up to `config.max_commits`.
///
/// When `config.root` is not inside a Git repository:
/// - if `config.require_git` is `false` (default), returns an empty vector gracefully;
/// - if `config.require_git` is `true`, returns [`IngestError::GitOpen`].
pub fn ingest_git_history(config: &IngestConfig) -> Result<Vec<SourceArtifact>, IngestError> {
    let repo = match discover_git_repo(&config.root) {
        Ok(repo) => repo,
        Err(err) if !config.require_git => {
            let _ = err;
            return Ok(Vec::new());
        }
        Err(err) => return Err(err),
    };

    let Ok(head_id) = repo.head_id() else {
        // Empty repository with no commits yet.
        return Ok(Vec::new());
    };

    let walk = repo
        .rev_walk([head_id.detach()])
        .all()
        .map_err(|err| IngestError::GitHistory {
            message: err.to_string(),
        })?;

    let mut artifacts = Vec::new();
    let max_commits = config.max_commits.unwrap_or(usize::MAX);

    for (idx, info_res) in walk.enumerate() {
        if idx >= max_commits {
            break;
        }
        let info = info_res.map_err(|err| IngestError::GitHistory {
            message: err.to_string(),
        })?;
        let commit = info.object().map_err(|err| IngestError::GitHistory {
            message: err.to_string(),
        })?;
        let commit_sha: Arc<str> = Arc::from(commit.id.to_hex().to_string());
        let commit_tree = commit.tree().map_err(|err| IngestError::GitHistory {
            message: err.to_string(),
        })?;

        let parent_tree = match commit.parent_ids().next() {
            Some(parent_id) => {
                let parent_commit = parent_id
                    .object()
                    .map_err(|err| IngestError::GitHistory {
                        message: err.to_string(),
                    })?
                    .into_commit();
                parent_commit
                    .tree()
                    .map_err(|err| IngestError::GitHistory {
                        message: err.to_string(),
                    })?
            }
            None => repo.empty_tree(),
        };

        let mut changes_platform =
            parent_tree
                .changes()
                .map_err(|err| IngestError::GitHistory {
                    message: err.to_string(),
                })?;
        let max_bytes = config.max_file_size_bytes;

        changes_platform
            .for_each_to_obtain_tree(&commit_tree, |change| {
                let (location, entry_mode, id) = match change {
                    Change::Addition {
                        location,
                        entry_mode,
                        id,
                        ..
                    }
                    | Change::Modification {
                        location,
                        entry_mode,
                        id,
                        ..
                    } => (location, entry_mode, id),
                    Change::Deletion { .. } | Change::Rewrite { .. } => {
                        return Ok::<Action, std::convert::Infallible>(Action::Continue);
                    }
                };

                if !entry_mode.is_blob() {
                    return Ok(Action::Continue);
                }

                let Ok(obj) = id.object() else {
                    return Ok(Action::Continue);
                };
                if obj.data.len() > max_bytes || is_likely_binary(&obj.data) {
                    return Ok(Action::Continue);
                }
                let Ok(text) = obj.data.to_str() else {
                    return Ok(Action::Continue);
                };
                let path_str = location.to_str_lossy().replace('\\', "/");

                artifacts.push(SourceArtifact {
                    path: Arc::from(path_str),
                    content: Arc::from(text),
                    git_commit: Some(Arc::clone(&commit_sha)),
                });

                Ok(Action::Continue)
            })
            .map_err(|err| IngestError::GitHistory {
                message: err.to_string(),
            })?;
    }

    Ok(artifacts)
}
