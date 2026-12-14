use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use firo::{Block, Network};
use firodata_db::ChainStore;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "firodata-cli-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn status_subcommand_does_not_create_databases_on_missing_or_sync_only_dir() {
    let bin = env!("CARGO_BIN_EXE_firodata");
    let guard = TempDirGuard::new("status");

    // 1. Missing directory: `firodata status` must fail and create zero directories or `.redb` files.
    let missing = guard.0.join("nonexistent-data-dir");
    let out_missing = Command::new(bin)
        .args(["--data-dir", missing.to_str().unwrap(), "status"])
        .output()
        .unwrap();
    assert!(
        !out_missing.status.success(),
        "status on missing --data-dir must exit non-zero"
    );
    assert!(
        !missing.exists(),
        "status on missing --data-dir must not create {}",
        missing.display()
    );

    // 2. Sync-only directory (`chain.redb` exists, `crawler.redb` absent): `status` must succeed
    //    without creating an empty `crawler.redb` file as a side effect.
    let sync_only = guard.0.join("sync-only");
    {
        let store = ChainStore::open(&sync_only, Network::Regtest, 8 * 1024 * 1024).unwrap();
        let genesis = Block::genesis(Network::Regtest);
        store.connect_blocks_batch(&[(0, &genesis)]).unwrap();
    }
    assert!(!sync_only.join("crawler.redb").exists());

    let out_sync = Command::new(bin)
        .args([
            "--network",
            "regtest",
            "--data-dir",
            sync_only.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert!(
        out_sync.status.success(),
        "status on initialized sync-only dir failed: {}",
        String::from_utf8_lossy(&out_sync.stderr)
    );
    assert!(
        !sync_only.join("crawler.redb").exists(),
        "status must not create crawler.redb when absent"
    );
}
