//! End-to-end integration tests simulating a vulnerable mini-repository.

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("rules"))
        .unwrap_or_else(|| PathBuf::from("rules"))
}

fn create_vulnerable_mini_repo() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();

    let synthetic_key = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
    let app_dir = root.join("app");
    let k8s_dir = root.join("k8s");
    std::fs::create_dir_all(&app_dir)?;
    std::fs::create_dir_all(&k8s_dir)?;

    // Production Python file: Secret (SEC-001) + OS command execution (SAST-001).
    std::fs::write(
        app_dir.join("runner.py"),
        format!(
            "import os\nAWS_KEY = \"{synthetic_key}\"\ndef execute(cmd):\n    os.system(cmd)\n"
        ),
    )?;

    // Test Python file: Secret inside def test_auth() must be attenuated and uncorrelated.
    std::fs::write(
        app_dir.join("test_runner.py"),
        format!("def test_auth():\n    mock_key = \"{synthetic_key}\"\n"),
    )?;

    // Dockerfile without non-root USER (IAC-001).
    std::fs::write(
        root.join("Dockerfile"),
        "FROM alpine:3.20\nCMD [\"python3\", \"app/runner.py\"]\n",
    )?;

    // Kubernetes manifest with privileged: true (IAC-002).
    std::fs::write(
        k8s_dir.join("deploy.yaml"),
        "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: api\n      securityContext:\n        privileged: true\n",
    )?;

    Ok(temp)
}

#[test]
fn mini_repo_triggers_cross_layer_correlation_and_valid_json_sarif()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = create_vulnerable_mini_repo()?;
    let bin = env!("CARGO_BIN_EXE_rustaud");
    let rules = rules_dir();

    // Verify structured experimental JSON output.
    let json_out = Command::new(bin)
        .args(["scan"])
        .arg(repo.path())
        .args(["--no-git", "--format", "json", "--rules"])
        .arg(&rules)
        .output()?;
    assert_eq!(json_out.status.code(), Some(1));

    let json_val: Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(json_val["schema_version"], "1.0.0");
    let findings = json_val["findings"]
        .as_array()
        .ok_or("missing findings array")?;
    assert!(findings.len() >= 5);

    let correlated_count = json_val["metrics"]["correlated_findings"]
        .as_u64()
        .ok_or("missing correlated_findings")?;
    assert!(correlated_count >= 4);

    // Ensure the TestCode secret did NOT trigger correlation.
    let test_secret = findings
        .iter()
        .find(|f| {
            f["rule_id"] == "SEC-001"
                && f["location"]["file_path"]
                    .as_str()
                    .is_some_and(|p| p.ends_with("test_runner.py"))
        })
        .ok_or("missing test_runner.py secret finding")?;
    assert_eq!(test_secret["ast_context"]["scope"], "test_code");
    assert_eq!(test_secret["severity"], "low");
    assert!(
        test_secret
            .get("correlated_with")
            .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
    );

    // Ensure both SAST-001 and Production SEC-001 escalated to Critical.
    let prod_secret = findings
        .iter()
        .find(|f| {
            f["rule_id"] == "SEC-001"
                && f["location"]["file_path"]
                    .as_str()
                    .is_some_and(|p| p.ends_with("runner.py") && !p.contains("test_"))
        })
        .ok_or("missing prod runner.py secret finding")?;
    assert_eq!(prod_secret["severity"], "critical");

    let sast_cmd = findings
        .iter()
        .find(|f| f["rule_id"] == "SAST-001")
        .ok_or("missing SAST-001 finding")?;
    assert_eq!(sast_cmd["severity"], "critical");

    // Verify SARIF v2.1.0 output.
    let sarif_out = Command::new(bin)
        .args(["scan"])
        .arg(repo.path())
        .args(["--no-git", "--format", "sarif", "--rules"])
        .arg(&rules)
        .output()?;
    assert_eq!(sarif_out.status.code(), Some(1));

    let sarif_val: Value = serde_json::from_slice(&sarif_out.stdout)?;
    assert_eq!(sarif_val["version"], "2.1.0");
    assert_eq!(sarif_val["runs"][0]["tool"]["driver"]["name"], "rustaud");
    let results = sarif_val["runs"][0]["results"]
        .as_array()
        .ok_or("missing SARIF results")?;
    assert_eq!(results.len(), findings.len());

    Ok(())
}
