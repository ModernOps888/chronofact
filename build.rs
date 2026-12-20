use std::path::Path;
use std::process::Command;

fn resolve_git_commit() -> String {
    if let Ok(env_sha) = std::env::var("CHRONOFACT_GIT_COMMIT") {
        let t = env_sha.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }

    if let Ok(output) = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
    {
        if output.status.success() {
            let sha = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !sha.is_empty() {
                return sha;
            }
        }
    }

    if let Ok(head) = std::fs::read_to_string(".git/HEAD") {
        let trimmed = head.trim();
        if let Some(ref_rel) = trimmed.strip_prefix("ref:") {
            let ref_path = Path::new(".git").join(ref_rel.trim());
            if let Ok(ref_sha) = std::fs::read_to_string(ref_path) {
                let short: String = ref_sha.trim().chars().take(12).collect();
                if !short.is_empty() {
                    return short;
                }
            }
        } else {
            let short: String = trimmed.chars().take(12).collect();
            if !short.is_empty() {
                return short;
            }
        }
    }

    "unknown".to_string()
}

fn main() {
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/refs/heads");
    println!("cargo:rustc-env=CHRONOFACT_GIT_COMMIT={}", resolve_git_commit());
}
