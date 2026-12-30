//! Fold a database's `-wal` sidecar back into the decrypted SQLite image.
//!
//! [`crate::crypto::decrypt_database`] returns the database as it was at its
//! last checkpoint. Everything committed since then lives only in the `-wal`
//! sidecar — and QQ keeps its WAL around for a long time, so "since the last
//! checkpoint" can mean "every message/account added in this session". Decrypt
//! the pages alone and the output is quietly stale: the newest logins are
//! missing from login.db, the newest messages from nt_msg.db.
//!
//! Replaying a WAL by hand means reimplementing a checkpoint: applying frames
//! up to the last commit, growing (or shrinking) the file, then fixing up page
//! 1's change counter, page count and version-valid-for fields. SQLite already
//! does all of that correctly, so we give it both decrypted files in a scratch
//! directory and let it checkpoint for us. Afterwards the image is switched
//! back to rollback-journal mode, so the result is a single self-contained file
//! with no sidecars to keep in sync.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use rusqlite::{Connection, OpenFlags};

use crate::crypto::decrypt::{PAGE_SIZE, WAL_FRAME_HDR_SIZE, WAL_HDR_SIZE, read_page1};
use crate::crypto::{
    Algo, decrypt_database, decrypt_database_to_file, decrypt_wal, decrypt_wal_to_file,
    resolve_algo_page1,
};
use crate::lockbyte::{LockByteFix, relocate_shifted_lockbyte};

/// A decrypted database, with the result of folding in its `-wal`, if any.
pub struct Decrypted {
    /// A self-contained plaintext SQLite image.
    pub bytes: Vec<u8>,
    /// Frames folded in from the `-wal` sidecar (0 when there was nothing to
    /// merge).
    #[cfg_attr(not(test), allow(dead_code))]
    pub wal_frames: usize,
    /// Why a `-wal` that exists was not merged. The image is then simply the
    /// last checkpoint, i.e. [`decrypt_database`]'s output.
    pub wal_warning: Option<String>,
}

/// Summary of streaming decryption written directly to a destination path.
pub struct DecryptedFile {
    /// Frames folded in from the `-wal` sidecar (0 when there was nothing to
    /// merge).
    pub wal_frames: usize,
    /// Why a `-wal` that exists was not merged (the output file still holds
    /// the last checkpoint).
    pub wal_warning: Option<String>,
    /// Outcome of QQ NT's >1 GiB shifted lock-byte page (`262145 -> 262144`)
    /// relocation.
    pub lockbyte_fix: LockByteFix,
}

/// Stream-decrypt `src_db` directly to `dst_db` and replay its `-wal` sidecar
/// in place in `dst_db`'s directory (never copying multi-GB databases into
/// RAM or `/tmp`).
pub fn decrypt_db_to_path(
    src_db: &Path,
    dst_db: &Path,
    passphrase: &[u8],
    preferred_algo: &Algo,
) -> io::Result<DecryptedFile> {
    let info = decrypt_database_to_file(src_db, dst_db, passphrase, preferred_algo)?;
    let src_wal = wal_sidecar(src_db);
    let dst_wal = wal_sidecar(dst_db);
    let dst_shm = shm_sidecar(dst_db);

    let (wal_frames, wal_warning, wal_relocated_std_lock_page) =
        match std::fs::metadata(&src_wal) {
            Ok(m) if m.len() > WAL_HDR_SIZE as u64 => match decrypt_wal_to_file(
                &info.salt,
                &src_wal,
                &dst_wal,
                passphrase,
                &info.algo,
                info.shifted_lockbyte_zero,
            ) {
                Ok(Some(wi)) => match checkpoint_in_place(dst_db, &dst_wal, wi.committed_pages) {
                    Ok(()) => {
                        cleanup_sidecars(&dst_wal, &dst_shm);
                        (wi.frames, None, wi.relocated_std_lock_page)
                    }
                    Err(e) => {
                        let _ = std::fs::remove_file(&dst_wal);
                        let _ = std::fs::remove_file(&dst_shm);
                        finalize_journal_mode(dst_db);
                        (0, Some(format!("WAL 回放失败：{e}")), false)
                    }
                },
                Ok(None) => {
                    finalize_journal_mode(dst_db);
                    (
                        0,
                        Some("WAL 头/首页校验不通过（可能来自运行中 QQ 的半截写入）".to_string()),
                        false,
                    )
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&dst_wal);
                    finalize_journal_mode(dst_db);
                    (0, Some(format!("WAL 解密失败：{e}")), false)
                }
            },
            Ok(_) => {
                finalize_journal_mode(dst_db);
                (0, None, false)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                finalize_journal_mode(dst_db);
                (0, None, false)
            }
            Err(e) => {
                finalize_journal_mode(dst_db);
                (0, Some(format!("无法读取 {}：{e}", src_wal.display())), false)
            }
        };

    let lockbyte_fix = if info.shifted_lockbyte_zero {
        relocate_shifted_lockbyte(dst_db, wal_relocated_std_lock_page)
            .unwrap_or_else(|e| LockByteFix::Skipped(format!("锁页修复出错：{e}")))
    } else {
        LockByteFix::NotNeeded
    };

    Ok(DecryptedFile { wal_frames, wal_warning, lockbyte_fix })
}

/// Decrypt `db_path` and, when it has one, replay its `-wal` sidecar (in memory).
#[cfg_attr(not(test), allow(dead_code))]
pub fn decrypt_db_file(path: &Path, passphrase: &[u8], algo: &Algo) -> io::Result<Decrypted> {
    let bytes = std::fs::read(path)?;
    decrypt_db_bytes(&bytes, &wal_sidecar(path), passphrase, algo)
}

/// Decrypt an already-read database image, plus the `-wal` sidecar at
/// `wal_path` when it holds something replayable.
pub fn decrypt_db_bytes(
    db_bytes: &[u8],
    wal_path: &Path,
    passphrase: &[u8],
    algo: &Algo,
) -> io::Result<Decrypted> {
    let page1 = read_page1(db_bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "数据库文件过小（缺少完整的第 1 页）",
        )
    })?;
    let effective_algo = resolve_algo_page1(page1, passphrase, *algo).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "数据库解密失败（算法或密钥不匹配）",
        )
    })?;
    let plain = decrypt_database(db_bytes, passphrase, &effective_algo).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "数据库解密失败（算法或密钥不匹配）",
        )
    })?;

    let skip = |warning: Option<String>| Decrypted {
        bytes: plain.clone(),
        wal_frames: 0,
        wal_warning: warning,
    };

    // A zero-length `-wal` is what SQLite leaves behind after a clean
    // checkpoint; there is nothing to replay.
    let wal = match std::fs::read(wal_path) {
        Ok(b) if b.len() > WAL_HDR_SIZE => b,
        Ok(_) => return Ok(skip(None)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(skip(None)),
        Err(e) => return Ok(skip(Some(format!("无法读取 {}：{e}", wal_path.display())))),
    };

    let Some(plain_wal) = decrypt_wal(db_bytes, &wal, passphrase, &effective_algo) else {
        return Ok(skip(Some(
            "WAL 头/首页校验不通过（可能来自运行中 QQ 的半截写入）".to_string(),
        )));
    };
    let frames = (plain_wal.len() - WAL_HDR_SIZE) / (WAL_FRAME_HDR_SIZE + PAGE_SIZE);

    match replay(&plain, &plain_wal) {
        Ok(bytes) => Ok(Decrypted {
            bytes,
            wal_frames: frames,
            wal_warning: None,
        }),
        Err(e) => Ok(skip(Some(format!("WAL 回放失败：{e}")))),
    }
}

/// `db_path`'s WAL sidecar: `<db_path>-wal`, as SQLite names it.
pub fn wal_sidecar(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push("-wal");
    PathBuf::from(os)
}

/// `db_path`'s SHM sidecar: `<db_path>-shm`, as SQLite names it.
fn shm_sidecar(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push("-shm");
    PathBuf::from(os)
}

/// Checkpoint `wal` directly into `db` in place and exit WAL mode so `db` is a
/// single self-contained file.
fn checkpoint_in_place(db: &Path, wal: &Path, committed_pages: u32) -> io::Result<()> {
    {
        let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(sqlite_err)?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(sqlite_err)?;

        let pages: i64 = conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .map_err(sqlite_err)?;
        if committed_pages != 0 && pages < i64::from(committed_pages) {
            return Err(io::Error::other(format!(
                "SQLite 只得到 {pages} 页，WAL 最后一个提交却声明 {committed_pages} 页",
            )));
        }

        let mode: String = conn
            .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
            .map_err(sqlite_err)?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(io::Error::other(format!(
                "SQLite 未能退出 WAL 模式（当前为 {mode}）",
            )));
        }
    }

    if std::fs::metadata(wal).is_ok_and(|m| m.len() > 0) {
        return Err(io::Error::other("SQLite 未能完整回放 WAL"));
    }
    Ok(())
}

/// Best-effort switch of a WAL-less output DB to rollback-journal mode so
/// downstream read-only viewers don't try to create `-shm` sidecars.
fn finalize_journal_mode(db: &Path) {
    if let Ok(conn) = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_WRITE) {
        let _ = conn.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get::<_, String>(0));
    }
    cleanup_sidecars(&wal_sidecar(db), &shm_sidecar(db));
}

fn cleanup_sidecars(wal: &Path, shm: &Path) {
    if std::fs::metadata(wal).is_ok_and(|m| m.len() == 0) {
        let _ = std::fs::remove_file(wal);
    }
    if shm.exists() {
        let _ = std::fs::remove_file(shm);
    }
}

/// Let SQLite replay `wal_plain` into `db_plain` and return the merged image.
fn replay(db_plain: &[u8], wal_plain: &[u8]) -> io::Result<Vec<u8>> {
    let dir = scratch_dir()?;
    let result = replay_in(&dir, db_plain, wal_plain);
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn replay_in(dir: &Path, db_plain: &[u8], wal_plain: &[u8]) -> io::Result<Vec<u8>> {
    let db = dir.join("merged.db");
    let wal = dir.join("merged.db-wal");
    std::fs::write(&db, db_plain)?;
    std::fs::write(&wal, wal_plain)?;

    let committed_pages = wal_committed_pages(wal_plain);
    {
        // Opening the pair makes SQLite rebuild the wal-index from our log and
        // verify every frame checksum we just computed.
        let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(sqlite_err)?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(sqlite_err)?;

        let pages: i64 = conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .map_err(sqlite_err)?;
        if committed_pages != 0 && pages < i64::from(committed_pages) {
            return Err(io::Error::other(format!(
                "SQLite 只得到 {pages} 页，WAL 最后一个提交却声明 {committed_pages} 页",
            )));
        }

        // Leave rollback-journal mode behind: one self-contained file, no
        // -wal/-shm to keep in sync. Switching modes checkpoints as well.
        let mode: String = conn
            .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
            .map_err(sqlite_err)?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(io::Error::other(format!(
                "SQLite 未能退出 WAL 模式（当前为 {mode}）",
            )));
        }
    }

    if std::fs::metadata(&wal).is_ok_and(|m| m.len() > 0) {
        return Err(io::Error::other("SQLite 未能完整回放 WAL"));
    }
    std::fs::read(&db)
}

/// Page count recorded by the last commit frame of a WAL (0 = no commit).
fn wal_committed_pages(wal_plain: &[u8]) -> u32 {
    let frame_size = WAL_FRAME_HDR_SIZE + PAGE_SIZE;
    let mut pages = 0;
    let mut off = WAL_HDR_SIZE;
    while off + frame_size <= wal_plain.len() {
        let n = u32::from_be_bytes(wal_plain[off + 4..off + 8].try_into().expect("4 bytes"));
        if n != 0 {
            pages = n; // 0 marks a non-commit frame
        }
        off += frame_size;
    }
    pages
}

fn sqlite_err(e: rusqlite::Error) -> io::Error {
    io::Error::other(format!("SQLite: {e}"))
}

/// A private scratch directory for one replay. `tempfile` isn't a dependency
/// (see Cargo.toml), so this mirrors `login_db`'s pid+counter naming — but the
/// directory is created exclusively and owner-only, since plaintext databases
/// (which the tool usually handles as root) live in it for the duration.
fn scratch_dir() -> io::Result<PathBuf> {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    for _ in 0..64 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut dir = std::env::temp_dir();
        let salt = &n as *const _ as usize;
        dir.push(format!(
            "x_key_scanner_wal_{}_{n}_{salt:x}",
            std::process::id()
        ));
        match create_private_dir(&dir) {
            // A name we didn't pick means someone else planted it (or a stale
            // run still owns it): pick another instead of writing into it.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
            Ok(()) => return Ok(dir),
        }
    }
    Err(io::Error::other("无法创建临时目录"))
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::decrypt::EXT_HEADER;
    use crate::login_db::{PRE_LOGIN_KEY, read_accounts};

    /// `PRAGMA integrity_check` on a decrypted image, in a scratch dir.
    fn integrity(bytes: &[u8]) -> String {
        let dir = scratch_dir().unwrap();
        let p = dir.join("check.db");
        std::fs::write(&p, bytes).unwrap();
        let conn = Connection::open_with_flags(&p, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
        let out: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    /// The `login.db` candidates of the QQ data root the environment points at.
    ///
    /// These tests need real QQ data, so they are opt-in:
    ///
    /// ```text
    /// X_KEY_SCANNER_QQ_DATA=$HOME/.config/QQ cargo test
    /// ```
    ///
    /// Unset (CI, or a machine without QQ) means "nothing to check", which is
    /// also why they must never guess at `HOME` — on a Windows runner it simply
    /// isn't set.
    fn local_login_dbs() -> Vec<PathBuf> {
        let Some(root) = std::env::var_os("X_KEY_SCANNER_QQ_DATA").map(PathBuf::from) else {
            return Vec::new();
        };
        crate::locate::login_db_candidates(&root)
            .into_iter()
            .filter(|p| p.exists())
            .collect()
    }

    #[test]
    fn real_login_db_merges_its_wal() {
        let Some(p) = local_login_dbs().into_iter().next() else {
            return;
        };
        let raw = std::fs::read(&p).unwrap();
        let algo = crate::crypto::detect_algo(&raw, PRE_LOGIN_KEY)
            .unwrap()
            .algo;
        let plain = decrypt_database(&raw, PRE_LOGIN_KEY, &algo).unwrap();

        let merged = decrypt_db_file(&p, PRE_LOGIN_KEY, &algo).unwrap();
        if std::fs::metadata(wal_sidecar(&p)).is_ok_and(|m| m.len() > WAL_HDR_SIZE as u64) {
            assert_eq!(merged.wal_warning, None);
            assert!(merged.wal_frames > 0);
            assert_eq!(integrity(&merged.bytes), "ok");
            assert!(
                merged.bytes.len() >= plain.len(),
                "a checkpoint never shrinks the image"
            );

            // The log has to make a difference: QQ rewrites the misc-data page
            // on every login and keeps it in the WAL.
            let changed = plain
                .chunks(PAGE_SIZE)
                .zip(merged.bytes.chunks(PAGE_SIZE))
                .filter(|(a, b)| a != b)
                .count();
            assert!(changed > 0, "nothing in the image came from the wal");
        }

        let (accounts, detected) = read_accounts(&p).unwrap();
        assert_eq!(detected, algo);
        println!(
            "{} accounts, {} wal frames",
            accounts.len(),
            merged.wal_frames
        );
    }

    /// Real-data check for the layout whose pages live *entirely* in the log:
    /// its main file is a lone page 1, which used to make decryption fail.
    #[test]
    fn real_login_db_with_all_pages_in_the_wal() {
        let Some(p) = local_login_dbs().into_iter().find(|p| {
            std::fs::metadata(p).is_ok_and(|m| m.len() == (EXT_HEADER + PAGE_SIZE) as u64)
        }) else {
            return;
        };
        let raw = std::fs::read(&p).unwrap();
        let algo = crate::crypto::detect_algo(&raw, PRE_LOGIN_KEY)
            .unwrap()
            .algo;

        let merged = decrypt_db_file(&p, PRE_LOGIN_KEY, &algo).unwrap();
        assert_eq!(merged.wal_warning, None);
        assert_eq!(integrity(&merged.bytes), "ok");
        // Every data page has to come from the log — decryption used to bail
        // out on exactly this shape.
        assert!(merged.bytes.len() > EXT_HEADER + PAGE_SIZE);
        // The schema (and everything else) is only reachable through the log.
        let _ = read_accounts(&p).expect("the wal must supply the tables");
    }

    /// Without a sidecar there is nothing to replay, and that is not an error.
    #[test]
    fn missing_wal_sidecar_keeps_the_plain_image() {
        let Some(src) = local_login_dbs().into_iter().next() else {
            return;
        };
        let raw = std::fs::read(&src).unwrap();
        let algo = crate::crypto::detect_algo(&raw, PRE_LOGIN_KEY)
            .unwrap()
            .algo;
        let plain = decrypt_database(&raw, PRE_LOGIN_KEY, &algo).unwrap();

        let dir = scratch_dir().unwrap();
        let lone = dir.join("login.db"); // no -wal next to it
        std::fs::write(&lone, &raw).unwrap();
        let decrypted = decrypt_db_file(&lone, PRE_LOGIN_KEY, &algo).unwrap();
        assert_eq!(decrypted.wal_frames, 0);
        assert_eq!(decrypted.wal_warning, None);
        assert_eq!(decrypted.bytes, plain);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A WAL copied out of a *running* QQ can end mid-frame or mid-write. The
    /// intact prefix must still replay rather than the whole log being dropped.
    #[test]
    fn torn_wal_keeps_the_intact_prefix() {
        let Some(src) = local_login_dbs()
            .into_iter()
            .find(|p| wal_sidecar(p).exists())
        else {
            return;
        };
        let raw = std::fs::read(&src).unwrap();
        let algo = crate::crypto::detect_algo(&raw, PRE_LOGIN_KEY)
            .unwrap()
            .algo;
        let wal = std::fs::read(wal_sidecar(&src)).unwrap();
        let frame = WAL_FRAME_HDR_SIZE + PAGE_SIZE;
        if (wal.len() - WAL_HDR_SIZE) / frame < 4 {
            return;
        }

        // Half a frame of log left over: the tail frames are simply gone.
        let mut cut = wal.clone();
        cut.truncate(WAL_HDR_SIZE + 3 * frame + 97);
        replay_broken_log(&raw, &cut, &algo, "truncated tail");

        // A page caught mid-write: the checksum chain stops at that frame.
        let mut torn = wal.clone();
        torn[WAL_HDR_SIZE + 3 * frame + 40] ^= 0xff;
        replay_broken_log(&raw, &torn, &algo, "torn frame");
    }

    /// Replay `broken` over `raw` in a scratch dir — in both cases above exactly
    /// the first three frames are intact — and require a healthy image.
    fn replay_broken_log(raw: &[u8], broken: &[u8], algo: &Algo, label: &str) {
        let dir = scratch_dir().unwrap();
        let db = dir.join("live.db");
        std::fs::write(&db, raw).unwrap();
        std::fs::write(wal_sidecar(&db), broken).unwrap();

        let decrypted = decrypt_db_file(&db, PRE_LOGIN_KEY, algo).unwrap();
        assert_eq!(decrypted.wal_warning, None, "{label}");
        assert_eq!(decrypted.wal_frames, 3, "{label}");
        assert_eq!(integrity(&decrypted.bytes), "ok", "{label}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// End-to-end synthetic test for streaming `decrypt_db_to_path` (no real QQ
    /// files needed): encrypts a WAL-mode SQLite DB and its `-wal` with
    /// `SHA512/SHA512`, passes a *different* preferred algorithm (`SHA1/SHA512`)
    /// to exercise per-DB fallback, and verifies the streamed output merges the
    /// WAL in place with no sidecars left behind.
    #[test]
    fn stream_decrypt_merges_wal_and_falls_back_algo() {
        use aes::Aes256;
        use aes::cipher::{BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
        use cbc::Encryptor;
        use crate::crypto::cipher::{IV_SIZE, KdfHmac, PageHmac};
        use crate::crypto::decrypt::{FAST_ITER, HMAC_MASK, KEY_SIZE, SALT_SIZE, derive_key};

        type Aes256CbcEnc = Encryptor<Aes256>;

        let pass = b"stream_test_16by";
        let actual_algo = Algo { page: PageHmac::Sha512, kdf: KdfHmac::Sha512 };
        let preferred_algo = Algo { page: PageHmac::Sha1, kdf: KdfHmac::Sha512 };
        let salt = *b"0123456789abcdef";
        let reserve = actual_algo.page.reserve(); // 80 bytes

        let key = derive_key(pass, &salt, &actual_algo);
        let mut hmac_salt = [0u8; SALT_SIZE];
        for i in 0..SALT_SIZE {
            hmac_salt[i] = salt[i] ^ HMAC_MASK;
        }
        let mut hmac_key = [0u8; KEY_SIZE];
        actual_algo.pbkdf2(&key, &hmac_salt, FAST_ITER, &mut hmac_key);

        let encrypt_page = |plain: &[u8], page_num: u32| -> Vec<u8> {
            assert_eq!(plain.len(), PAGE_SIZE);
            let skip = if page_num == 1 { SALT_SIZE } else { 0 };
            let enc_len = PAGE_SIZE - skip - reserve;
            let iv = [page_num as u8; IV_SIZE];
            let mut ct = plain[skip..skip + enc_len].to_vec();
            Aes256CbcEnc::new(&key.into(), &iv.into())
                .encrypt_padded_mut::<NoPadding>(&mut ct, enc_len)
                .expect("block-aligned");

            let mut out = vec![0u8; PAGE_SIZE];
            if page_num == 1 {
                out[..SALT_SIZE].copy_from_slice(&salt);
            }
            out[skip..skip + enc_len].copy_from_slice(&ct);
            let data_end = PAGE_SIZE - reserve;
            out[data_end..data_end + IV_SIZE].copy_from_slice(&iv);

            let mut hmac_in = Vec::with_capacity(enc_len + IV_SIZE + 4);
            hmac_in.extend_from_slice(&ct);
            hmac_in.extend_from_slice(&iv);
            hmac_in.extend_from_slice(&page_num.to_le_bytes());
            let mac = actual_algo.page_hmac(&hmac_key, &hmac_in);
            out[data_end + IV_SIZE..data_end + IV_SIZE + mac.len()].copy_from_slice(&mac);
            out
        };

        let wal_cksum = |seed: [u32; 2], chunks: [&[u8]; 2], le: bool| -> [u32; 2] {
            let mut s = seed;
            for src in chunks {
                for pair in src.chunks_exact(8) {
                    let w0 = if le {
                        u32::from_le_bytes(pair[..4].try_into().unwrap())
                    } else {
                        u32::from_be_bytes(pair[..4].try_into().unwrap())
                    };
                    let w1 = if le {
                        u32::from_le_bytes(pair[4..].try_into().unwrap())
                    } else {
                        u32::from_be_bytes(pair[4..].try_into().unwrap())
                    };
                    s[0] = s[0].wrapping_add(w0).wrapping_add(s[1]);
                    s[1] = s[1].wrapping_add(w1).wrapping_add(s[0]);
                }
            }
            s
        };

        // Create a real WAL-mode SQLite DB with reserved bytes matching `reserve`.
        // Setting byte 20 and running VACUUM makes SQLite rewrite every page
        // leaving the trailing `reserve` bytes unused (just like SQLCipher).
        let dir = scratch_dir().unwrap();
        let plain_db = dir.join("plain.db");
        {
            let conn = Connection::open(&plain_db).unwrap();
            conn.execute_batch("PRAGMA page_size=4096; CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);").unwrap();
        }
        let mut base_bytes = std::fs::read(&plain_db).unwrap();
        base_bytes[20] = reserve as u8;
        std::fs::write(&plain_db, &base_bytes).unwrap();
        {
            let conn = Connection::open(&plain_db).unwrap();
            conn.execute_batch("VACUUM; PRAGMA journal_mode=WAL;").unwrap();
            for i in 0..10 {
                conn.execute("INSERT INTO t VALUES (?1, ?2)", (i, format!("base-{i}"))).unwrap();
            }
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        }

        let conn = Connection::open(&plain_db).unwrap();
        conn.execute_batch("PRAGMA wal_autocheckpoint=0;").unwrap();
        for i in 10..20 {
            conn.execute("INSERT INTO t VALUES (?1, ?2)", (i, format!("wal-{i}"))).unwrap();
        }
        let plain_base = std::fs::read(&plain_db).unwrap();
        let plain_wal = std::fs::read(wal_sidecar(&plain_db)).unwrap();
        drop(conn);

        // Encrypt base DB (with 1024-byte QQ header) and its WAL.
        let enc_db = dir.join("enc.db");
        let mut enc_bytes = vec![0u8; EXT_HEADER];
        enc_bytes[..16].copy_from_slice(b"SQLite header 3\0");
        for (idx, page) in plain_base.chunks_exact(PAGE_SIZE).enumerate() {
            enc_bytes.extend_from_slice(&encrypt_page(page, (idx + 1) as u32));
        }
        std::fs::write(&enc_db, &enc_bytes).unwrap();

        let le = u32::from_be_bytes(plain_wal[..4].try_into().unwrap()) == 0x377f_0682;
        let hdr = &plain_wal[..WAL_HDR_SIZE];
        let hdr_seed = wal_cksum([0, 0], [&hdr[..24], &[]], le);
        let mut enc_wal = Vec::with_capacity(plain_wal.len());
        enc_wal.extend_from_slice(hdr);
        let frame_sz = WAL_FRAME_HDR_SIZE + PAGE_SIZE;
        let mut running = hdr_seed;
        for chunk in plain_wal[WAL_HDR_SIZE..].chunks_exact(frame_sz) {
            let mut fh: [u8; WAL_FRAME_HDR_SIZE] = chunk[..WAL_FRAME_HDR_SIZE].try_into().unwrap();
            let pg = u32::from_be_bytes(fh[..4].try_into().unwrap());
            let ep = encrypt_page(&chunk[WAL_FRAME_HDR_SIZE..], pg);
            running = wal_cksum(running, [&fh[..8], &ep], le);
            fh[16..20].copy_from_slice(&running[0].to_be_bytes());
            fh[20..24].copy_from_slice(&running[1].to_be_bytes());
            enc_wal.extend_from_slice(&fh);
            enc_wal.extend_from_slice(&ep);
        }
        std::fs::write(wal_sidecar(&enc_db), &enc_wal).unwrap();

        // Stream-decrypt using wrong preferred_algo (SHA1/SHA512) -> must fall back
        // to SHA512/SHA512, merge the WAL in place, and produce a clean DB.
        let out_db = dir.join("out.db");
        let res = decrypt_db_to_path(&enc_db, &out_db, pass, &preferred_algo).unwrap();
        assert_eq!(res.wal_warning, None);
        assert!(res.wal_frames > 0);
        assert!(!wal_sidecar(&out_db).exists());
        assert!(!shm_sidecar(&out_db).exists());

        let out_conn = Connection::open_with_flags(&out_db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let ic: String = out_conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
        assert_eq!(ic, "ok");
        let count: i64 = out_conn.query_row("SELECT count(*) FROM t", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 20);
        drop(out_conn);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--output` must land a single self-contained file: no `-wal` sidecar for
    /// whoever opens the result later.
    #[test]
    fn output_image_is_self_contained() {
        let Some(src) = local_login_dbs()
            .into_iter()
            .find(|p| wal_sidecar(p).exists())
        else {
            return;
        };
        let algo = crate::crypto::detect_algo(&std::fs::read(&src).unwrap(), PRE_LOGIN_KEY)
            .unwrap()
            .algo;
        let dir = scratch_dir().unwrap();
        crate::decrypt_login_db(&dir, &src, algo).unwrap();
        assert!(dir.join("login.db").exists());
        assert!(!dir.join("login.db-wal").exists());
        let written = std::fs::read(dir.join("login.db")).unwrap();
        assert_eq!(integrity(&written), "ok");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
