//! Hand-written SQLCipher v4 page decryption for QQ NT databases.
//!
//! Layout of a QQ NT encrypted DB (page size 4096, confirmed constant across
//! every DB under `nt_db/`):
//!
//! ```text
//! [ 1024-byte QQ wrapper ][ SQLCipher page 1 ][ page 2 ] ...
//!                          ^ salt = first 16 bytes of page 1
//! ```
//!
//! Each page ends with a `reserve` region = IV (16) + page-HMAC digest, rounded
//! up to a 16-byte boundary. Page 1's encrypted data starts *after* the 16-byte
//! salt; later pages have no salt.
//!
//! We deliberately do NOT verify or require the page HMAC to match when merely
//! decrypting — verification is a separate, opt-in step (`verify_key`) used for
//! algorithm/key brute-forcing. This mirrors nt_helper's manual `decrypt.rs`
//! path but without the offset-VFS / sqlcipher machinery.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::crypto::cipher::{Algo, IV_SIZE};

/// QQ NT prepends this many bytes before the real SQLCipher stream.
pub const EXT_HEADER: usize = 1024;
pub const PAGE_SIZE: usize = 4096;
pub const SALT_SIZE: usize = 16;
pub const KEY_SIZE: usize = 32;

/// SQLCipher v4 default KDF iteration count used by QQ NT.
pub const KDF_ITER: u32 = 4000;
/// Fast iteration count SQLCipher uses to derive the per-page HMAC key.
pub const FAST_ITER: u32 = 2;
/// SQLCipher's HMAC-salt mask: the HMAC-key salt = page salt XOR 0x3a.
pub const HMAC_MASK: u8 = 0x3a;

/// SQLite WAL header: magic, format version, page size, salt, checksum.
pub const WAL_HDR_SIZE: usize = 32;
/// SQLite WAL frame header: page number, commit size, salt, checksum.
pub const WAL_FRAME_HDR_SIZE: usize = 24;

/// Derive the 32-byte AES key from a passphrase + the DB's page-1 salt.
pub fn derive_key(passphrase: &[u8], salt: &[u8], algo: &Algo) -> [u8; KEY_SIZE] {
    let mut key = [0u8; KEY_SIZE];
    algo.pbkdf2(passphrase, salt, KDF_ITER, &mut key);
    key
}

/// Decrypt a single page body given the already-derived AES key.
///
/// `skip` is the number of leading bytes to skip (16 for page 1's salt, else 0).
/// Returns the decrypted data segment (ciphertext region only, HMAC/IV stripped).
fn decrypt_page(page: &[u8], key: &[u8; KEY_SIZE], skip: usize, reserve: usize) -> Option<Vec<u8>> {
    let data_len = PAGE_SIZE - skip;
    let enc_len = data_len.checked_sub(reserve)?;
    let ct = &page[skip..skip + enc_len];
    let iv = &page[skip + enc_len..skip + enc_len + IV_SIZE];
    crate::crypto::cipher::aes256_cbc_decrypt(key, iv, ct)
}

/// Result of probing a (key, algo) pair against a database.
pub struct Verified {
    pub algo: Algo,
}

/// Read the first `EXT_HEADER + PAGE_SIZE` bytes and return page 1 (salt-first).
pub fn read_page1(bytes: &[u8]) -> Option<&[u8]> {
    bytes.get(EXT_HEADER..EXT_HEADER + PAGE_SIZE)
}

/// Verify a (passphrase, algo) guess against page 1 (salt-first, 4096 bytes).
///
/// The authoritative check is the SQLCipher page HMAC, computed over the page's
/// *ciphertext* (independent of AES decryption) — exactly nt_helper's
/// `verify_key_hmac`. This is why looking for the "SQLite format 3" magic in the
/// decrypted body is wrong: page 1's first 16 plaintext bytes are replaced by
/// the salt, so the decrypted body starts at file offset 16 and never contains
/// the magic.
///
/// When the page HMAC is disabled (`PageHmac::None`) there is nothing to verify
/// on the ciphertext, so we fall back to decrypting page 1 and checking SQLite
/// header invariants that live at/after offset 16.
///
/// Returns the derived AES key on success.
pub fn verify_key_page1(page1: &[u8], passphrase: &[u8], algo: &Algo) -> Option<[u8; KEY_SIZE]> {
    if page1.len() < PAGE_SIZE {
        return None;
    }
    let salt = &page1[..SALT_SIZE];
    let key = derive_key(passphrase, salt, algo);

    let hmac_size = algo.page.digest_size();
    if hmac_size == 0 {
        // No page HMAC: decrypt and sanity-check the SQLite header fields that
        // sit just past the salt-occupied first 16 bytes.
        let reserve = algo.page.reserve();
        let body = decrypt_page(page1, &key, SALT_SIZE, reserve)?;
        return sqlite_header_tail_ok(&body).then_some(key);
    }

    // Page-HMAC path: recompute the stored per-page HMAC over the ciphertext.
    let reserve = algo.page.reserve();
    let data_end = PAGE_SIZE - reserve;

    let mut hmac_salt = [0u8; SALT_SIZE];
    for i in 0..SALT_SIZE {
        hmac_salt[i] = page1[i] ^ HMAC_MASK;
    }
    let mut hmac_key = [0u8; KEY_SIZE];
    algo.pbkdf2(&key, &hmac_salt, FAST_ITER, &mut hmac_key);

    let mut hmac_in = Vec::with_capacity(data_end - SALT_SIZE + IV_SIZE + 4);
    hmac_in.extend_from_slice(&page1[SALT_SIZE..data_end]);
    hmac_in.extend_from_slice(&page1[data_end..data_end + IV_SIZE]);
    hmac_in.extend_from_slice(&1u32.to_le_bytes()); // page number, little-endian

    let computed = algo.page_hmac(&hmac_key, &hmac_in);
    let stored = &page1[data_end + IV_SIZE..data_end + IV_SIZE + hmac_size];

    let matches = computed.len() == hmac_size
        && computed
            .iter()
            .zip(stored)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    matches.then_some(key)
}

/// The decrypted page-1 body starts at file offset 16 (the salt replaces bytes
/// 0..16). Check the fixed SQLite header fields that follow: page size (16..18,
/// big-endian, must be a power of two ≥ 512) and the payload-fraction constants
/// (64/32/32 at offsets 21/22/23 → body 5/6/7).
fn sqlite_header_tail_ok(body: &[u8]) -> bool {
    if body.len() < 8 {
        return false;
    }
    let page_size = u16::from_be_bytes([body[0], body[1]]);
    let page_ok = page_size == 1 /* 65536 sentinel */
        || (page_size >= 512 && page_size.is_power_of_two());
    page_ok && body[5] == 64 && body[6] == 32 && body[7] == 32
}

/// Brute-force the algorithm pair for `db_bytes` given a known `passphrase`.
///
/// Tries all 12 combinations and returns the first that decrypts page 1. The
/// algorithm-detection step must not be skipped: uncommon pairs do occur.
pub fn detect_algo(db_bytes: &[u8], passphrase: &[u8]) -> Option<Verified> {
    let page1 = read_page1(db_bytes)?;
    detect_algo_page1(page1, passphrase)
}

/// Brute-force the algorithm pair against a 4096-byte page 1 slice.
pub fn detect_algo_page1(page1: &[u8], passphrase: &[u8]) -> Option<Verified> {
    Algo::all()
        .find_map(|algo| verify_key_page1(page1, passphrase, &algo).map(|_| Verified { algo }))
}

/// Resolve the algorithm pair for a single database, trying `preferred` first
/// (usually the one detected from `settings.db`) and falling back to all
/// remaining pairs when a sibling DB (e.g. `guild1.db`) uses a different HMAC
/// or KDF setting with the same passphrase.
pub fn resolve_algo_page1(page1: &[u8], passphrase: &[u8], preferred: Algo) -> Option<Algo> {
    if verify_key_page1(page1, passphrase, &preferred).is_some() {
        return Some(preferred);
    }
    Algo::all()
        .filter(|&a| a != preferred)
        .find(|algo| verify_key_page1(page1, passphrase, algo).is_some())
}

/// Decrypt an entire QQ NT database to a plaintext SQLite file (in memory).
///
/// `passphrase` is derived per-page via PBKDF2; `algo` must already be known
/// (use [`detect_algo`] first). Page 1 gets a fresh SQLite header written so the
/// output is a standalone, openable SQLite file.
pub fn decrypt_database(db_bytes: &[u8], passphrase: &[u8], algo: &Algo) -> Option<Vec<u8>> {
    // A database whose pages all live in the `-wal` sidecar still has a valid
    // page 1 (SQLite always writes it), so one page is enough to be a base.
    if db_bytes.len() < EXT_HEADER + PAGE_SIZE {
        return None;
    }
    let sc = &db_bytes[EXT_HEADER..];
    let total_pages = sc.len() / PAGE_SIZE;
    let reserve = algo.page.reserve();
    let salt = &sc[..SALT_SIZE];
    let key = derive_key(passphrase, salt, algo);

    let mut out = Vec::with_capacity(total_pages * PAGE_SIZE);
    for page_num in 1..=total_pages {
        let off = (page_num - 1) * PAGE_SIZE;
        let page = &sc[off..off + PAGE_SIZE];
        let skip = if page_num == 1 { SALT_SIZE } else { 0 };
        let dec = decrypt_page(page, &key, skip, reserve)?;
        out.extend_from_slice(&plaintext_page(page_num as u32, &dec));
    }
    Some(out)
}

/// Build the plaintext image of one page from its decrypted body.
///
/// Page 1 is special in both the main file and the WAL: its first 16 on-disk
/// bytes hold the salt, replacing the plaintext `"SQLite format 3\0"` magic.
/// The encrypted body therefore starts at page offset 16 and the page-size
/// field has to be restored. Every other page's body starts at offset 0.
fn plaintext_page(page_num: u32, body: &[u8]) -> Vec<u8> {
    let mut full = vec![0u8; PAGE_SIZE];
    if page_num == 1 {
        full[..16].copy_from_slice(b"SQLite format 3\0");
        let n = body.len().min(PAGE_SIZE - 16);
        full[16..16 + n].copy_from_slice(&body[..n]);
        full[16] = (PAGE_SIZE >> 8) as u8;
        full[17] = (PAGE_SIZE & 0xff) as u8;
    } else {
        let n = body.len().min(PAGE_SIZE);
        full[..n].copy_from_slice(&body[..n]);
    }
    full
}

/// Buffer size for streaming file decryption (1 MiB).
const STREAM_BUF_SIZE: usize = 1024 * 1024;

/// Metadata produced by [`decrypt_database_to_file`].
#[derive(Debug, Clone, Copy)]
pub struct StreamDecryptInfo {
    pub salt: [u8; SALT_SIZE],
    pub algo: Algo,
    /// True when the encrypted DB spans > 1 GiB and page 262,144 (QQ NT's
    /// shifted lock-byte page) was all zeros on disk.
    pub shifted_lockbyte_zero: bool,
}

/// Metadata produced by [`decrypt_wal_to_file`].
#[derive(Debug, Clone, Copy)]
pub struct WalDecryptInfo {
    pub frames: usize,
    pub committed_pages: u32,
    /// True when a WAL frame for standard SQLite's lock-byte page (262,145) was
    /// rewritten to target QQ's empty page 262,144 instead.
    pub relocated_std_lock_page: bool,
}

/// Stream-decrypt a QQ NT database from `src` directly to `dst`, one 4096-byte
/// page at a time (~2 MiB peak RAM regardless of file size).
///
/// Resolves the SQLCipher algorithm pair per file, trying `preferred_algo`
/// first and falling back to the remaining pairs when a sibling DB uses a
/// different HMAC/KDF setting.
pub fn decrypt_database_to_file(
    src: &Path,
    dst: &Path,
    passphrase: &[u8],
    preferred_algo: &Algo,
) -> io::Result<StreamDecryptInfo> {
    let file_len = std::fs::metadata(src)?.len() as usize;
    if file_len < EXT_HEADER + PAGE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "数据库文件过小（缺少完整的第 1 页）",
        ));
    }
    let total_pages = (file_len - EXT_HEADER) / PAGE_SIZE;

    let mut in_file = File::open(src)?;
    in_file.seek(SeekFrom::Start(EXT_HEADER as u64))?;
    let mut page1 = [0u8; PAGE_SIZE];
    in_file.read_exact(&mut page1)?;

    let algo = resolve_algo_page1(&page1, passphrase, *preferred_algo).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "数据库解密失败（算法或密钥不匹配）",
        )
    })?;
    let mut salt = [0u8; SALT_SIZE];
    salt.copy_from_slice(&page1[..SALT_SIZE]);
    let key = derive_key(passphrase, &salt, &algo);
    let reserve = algo.page.reserve();

    let mut shifted_lockbyte_zero = false;
    let mut out_file = BufWriter::with_capacity(STREAM_BUF_SIZE, File::create(dst)?);
    let write_res: io::Result<()> = (|| {
        let dec1 = decrypt_page(&page1, &key, SALT_SIZE, reserve).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "第 1 页解密失败")
        })?;
        out_file.write_all(&plaintext_page(1, &dec1))?;

        let mut reader = BufReader::with_capacity(STREAM_BUF_SIZE, in_file);
        let mut page_buf = [0u8; PAGE_SIZE];
        for page_num in 2..=total_pages {
            reader.read_exact(&mut page_buf)?;
            if page_num as u32 == crate::lockbyte::QQ_LOCK_PAGE
                && page_buf.iter().all(|&b| b == 0)
            {
                // QQ NT's shifted 1 GiB lock-byte page is never written or
                // encrypted; keep it all-zero so `lockbyte` can relocate page
                // 262,145 into this slot cleanly.
                shifted_lockbyte_zero = true;
                out_file.write_all(&[0u8; PAGE_SIZE])?;
                continue;
            }
            let dec = decrypt_page(&page_buf, &key, 0, reserve).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, format!("第 {page_num} 页解密失败"))
            })?;
            out_file.write_all(&plaintext_page(page_num as u32, &dec))?;
        }
        out_file.flush()
    })();

    if let Err(e) = write_res {
        drop(out_file);
        let _ = std::fs::remove_file(dst);
        return Err(e);
    }

    Ok(StreamDecryptInfo { salt, algo, shifted_lockbyte_zero })
}

/// Stream-decrypt a `-wal` sidecar from `src_wal` directly to `dst_wal`, using
/// the main database's `salt` and resolved `algo`.
///
/// When `relocate_std_lock_page` is true (a >1 GiB QQ NT DB whose page 262,144
/// is all-zero), any WAL frame targeting page 262,145 is retargeted to page
/// 262,144 before recomputing the WAL checksum so SQLite never writes into its
/// 1 GiB lock-byte region during checkpointing (critical on Windows).
///
/// Returns `Ok(None)` when the WAL has no intact replayable frames (unknown
/// magic, non-4096 page size, broken header checksum, or first frame invalid).
pub fn decrypt_wal_to_file(
    salt: &[u8; SALT_SIZE],
    src_wal: &Path,
    dst_wal: &Path,
    passphrase: &[u8],
    algo: &Algo,
    relocate_std_lock_page: bool,
) -> io::Result<Option<WalDecryptInfo>> {
    let wal_len = std::fs::metadata(src_wal)?.len() as usize;
    if wal_len <= WAL_HDR_SIZE {
        return Ok(None);
    }

    let mut reader = BufReader::with_capacity(STREAM_BUF_SIZE, File::open(src_wal)?);
    let mut hdr = [0u8; WAL_HDR_SIZE];
    reader.read_exact(&mut hdr)?;

    let magic = match be_u32(&hdr[0..4]) {
        Some(m) => m,
        None => return Ok(None),
    };
    let little_endian = match magic {
        0x377f_0682 => true,
        0x377f_0683 => false,
        _ => return Ok(None),
    };
    if be_u32(&hdr[8..12]).unwrap_or(0) as usize != PAGE_SIZE {
        return Ok(None);
    }
    let hdr_seed = wal_checksum([0, 0], [&hdr[..24], &[]], little_endian);
    if hdr_seed != [be_u32(&hdr[24..28]).unwrap(), be_u32(&hdr[28..32]).unwrap()] {
        return Ok(None);
    }

    let frame_size = WAL_FRAME_HDR_SIZE + PAGE_SIZE;
    let total_frames = (wal_len - WAL_HDR_SIZE) / frame_size;
    let hdr_salt = &hdr[16..24];

    // Pass 1: count intact frames in the current WAL generation.
    let mut running = hdr_seed;
    let mut intact = 0usize;
    let mut committed_pages = 0u32;
    let mut fh = [0u8; WAL_FRAME_HDR_SIZE];
    let mut page = [0u8; PAGE_SIZE];
    for _ in 0..total_frames {
        reader.read_exact(&mut fh)?;
        reader.read_exact(&mut page)?;
        if &fh[8..16] != hdr_salt {
            break;
        }
        running = wal_checksum(running, [&fh[..8], &page], little_endian);
        if running != [be_u32(&fh[16..20]).unwrap(), be_u32(&fh[20..24]).unwrap()] {
            break;
        }
        let commit_sz = be_u32(&fh[4..8]).unwrap();
        if commit_sz != 0 {
            committed_pages = commit_sz;
        }
        intact += 1;
    }
    if intact == 0 {
        return Ok(None);
    }

    // Pass 2: decrypt intact frames and rebuild rolling plaintext checksums.
    reader.seek(SeekFrom::Start(WAL_HDR_SIZE as u64))?;
    let key = derive_key(passphrase, salt, algo);
    let reserve = algo.page.reserve();

    let mut relocated_std_lock_page = false;
    let mut out = BufWriter::with_capacity(STREAM_BUF_SIZE, File::create(dst_wal)?);
    let write_res: io::Result<()> = (|| {
        out.write_all(&hdr)?;
        let mut running = hdr_seed;
        for _ in 0..intact {
            reader.read_exact(&mut fh)?;
            reader.read_exact(&mut page)?;

            let page_num = be_u32(&fh[..4]).unwrap();
            let skip = if page_num == 1 { SALT_SIZE } else { 0 };
            let body = decrypt_page(&page, &key, skip, reserve).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "WAL 帧解密失败")
            })?;
            let plain = plaintext_page(page_num, &body);

            let mut new_hdr = fh;
            if relocate_std_lock_page && page_num == crate::lockbyte::STD_LOCK_PAGE {
                new_hdr[..4].copy_from_slice(&crate::lockbyte::QQ_LOCK_PAGE.to_be_bytes());
                relocated_std_lock_page = true;
            }
            running = wal_checksum(running, [&new_hdr[..8], &plain], little_endian);
            new_hdr[16..20].copy_from_slice(&running[0].to_be_bytes());
            new_hdr[20..24].copy_from_slice(&running[1].to_be_bytes());

            out.write_all(&new_hdr)?;
            out.write_all(&plain)?;
        }
        out.flush()
    })();

    if let Err(e) = write_res {
        drop(out);
        let _ = std::fs::remove_file(dst_wal);
        return Err(e);
    }

    Ok(Some(WalDecryptInfo {
        frames: intact,
        committed_pages,
        relocated_std_lock_page,
    }))
}

/// SQLite's rolling WAL checksum: two 32-bit accumulators advanced over 8-byte
/// word pairs. `little_endian` is fixed by the WAL magic (`0x377f0682` =
/// little, `0x377f0683` = big) and is otherwise unrelated to the host's byte
/// order.
///
/// Every input length used here is a multiple of 8: the WAL header contributes
/// 24 bytes, a frame its first 8 header bytes plus a whole page.
fn wal_checksum(seed: [u32; 2], chunks: [&[u8]; 2], little_endian: bool) -> [u32; 2] {
    let word = |b: &[u8]| -> u32 {
        let b: [u8; 4] = b.try_into().expect("checksum runs on whole words");
        if little_endian {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let mut s = seed;
    for src in chunks {
        for pair in src.chunks_exact(8) {
            let (w0, w1) = (word(&pair[..4]), word(&pair[4..]));
            s[0] = s[0].wrapping_add(w0).wrapping_add(s[1]);
            s[1] = s[1].wrapping_add(w1).wrapping_add(s[0]);
        }
    }
    s
}

fn be_u32(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

/// Decrypt the `-wal` sidecar belonging to the database in `db_bytes`.
///
/// A WAL is *not* wrapped in SQLCipher's envelope the way the main file is: its
/// 32-byte header and every 24-byte frame header stay plaintext, and each frame
/// carries one encrypted page — page 1 keeping its 16-byte salt prefix, exactly
/// like the main file. The AES key is the main database's (derived from the
/// salt stored in page 1), so a single passphrase covers both files.
///
/// SQLite's frame checksums are computed over the frame *as stored*, i.e. over
/// the ciphertext. Decrypting the pages therefore invalidates them, so we
/// rebuild the whole rolling chain over the plaintext pages — hand a replayed
/// log with the original checksums to SQLite and it treats every frame as torn
/// and silently drops the data.
///
/// Only the intact prefix is kept (validation stops at the first checksum
/// mismatch, mirroring SQLite's own recovery), which stops a WAL captured from
/// a live QQ from contributing half-written pages.
///
/// Returns `None` when there is nothing usable to replay: unknown magic, a page
/// size that isn't the 4096 we decrypt, a broken header checksum, or a first
/// frame that doesn't verify.
pub fn decrypt_wal(db_bytes: &[u8], wal: &[u8], passphrase: &[u8], algo: &Algo) -> Option<Vec<u8>> {
    let page1 = read_page1(db_bytes)?;
    let salt = &page1[..SALT_SIZE];
    let key = derive_key(passphrase, salt, algo);
    let reserve = algo.page.reserve();

    let magic = be_u32(wal.get(0..4)?)?;
    let little_endian = match magic {
        0x377f_0682 => true,
        0x377f_0683 => false,
        _ => return None,
    };
    // 1 is SQLite's encoding of a 65536-byte page, which we can't decrypt.
    if be_u32(wal.get(8..12)?)? as usize != PAGE_SIZE {
        return None;
    }

    let hdr = wal.get(..WAL_HDR_SIZE)?;
    let hdr_seed = wal_checksum([0, 0], [&hdr[..24], &[]], little_endian);
    if hdr_seed != [be_u32(&hdr[24..28])?, be_u32(&hdr[28..32])?] {
        return None;
    }

    let frame_size = WAL_FRAME_HDR_SIZE + PAGE_SIZE;
    let frames = (wal.len() - WAL_HDR_SIZE) / frame_size;
    let hdr_salt = &hdr[16..24];

    // Pass 1: how much of the log is intact according to the WAL generation
    // salt and stored (ciphertext) checksums? SQLite reuses WAL slots across
    // checkpoints, so frames after the current generation carry an older salt
    // and must stop replay just like a checksum mismatch.
    let mut running = hdr_seed;
    let mut intact = 0usize;
    for i in 0..frames {
        let off = WAL_HDR_SIZE + i * frame_size;
        let fh = &wal[off..off + WAL_FRAME_HDR_SIZE];
        if &fh[8..16] != hdr_salt {
            break;
        }
        let page = &wal[off + WAL_FRAME_HDR_SIZE..off + frame_size];
        running = wal_checksum(running, [&fh[..8], page], little_endian);
        if running != [be_u32(&fh[16..20])?, be_u32(&fh[20..24])?] {
            break;
        }
        intact += 1;
    }
    if intact == 0 {
        return None;
    }

    // Pass 2: decrypt the pages and redo the chain over the plaintext ones. The
    // header is copied verbatim — nothing in it changes, so its checksum stays
    // valid.
    let mut out = Vec::with_capacity(WAL_HDR_SIZE + intact * frame_size);
    out.extend_from_slice(hdr);
    let mut running = hdr_seed;
    for i in 0..intact {
        let off = WAL_HDR_SIZE + i * frame_size;
        let fh = &wal[off..off + WAL_FRAME_HDR_SIZE];
        let page = &wal[off + WAL_FRAME_HDR_SIZE..off + frame_size];

        let page_num = be_u32(&fh[..4])?;
        let skip = if page_num == 1 { SALT_SIZE } else { 0 };
        let body = decrypt_page(page, &key, skip, reserve)?;
        let plain = plaintext_page(page_num, &body);

        let mut new_hdr = [0u8; WAL_FRAME_HDR_SIZE];
        new_hdr.copy_from_slice(fh);
        running = wal_checksum(running, [&new_hdr[..8], &plain], little_endian);
        new_hdr[16..20].copy_from_slice(&running[0].to_be_bytes());
        new_hdr[20..24].copy_from_slice(&running[1].to_be_bytes());

        out.extend_from_slice(&new_hdr);
        out.extend_from_slice(&plain);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// The running checksum has to be byte-identical to SQLite's, or every
    /// frame we hand back looks torn. Generate a real WAL and check both the
    /// header and each frame — this pins the word order (magic `0x377f0682`
    /// means little-endian words on any host) and the 8-byte stride.
    #[test]
    fn resolve_algo_falls_back_when_sibling_db_uses_different_hmac() {
        use crate::crypto::cipher::{KdfHmac, PageHmac};

        let pass = b"test_pass_16byte";
        let actual = Algo { page: PageHmac::Sha512, kdf: KdfHmac::Sha512 };
        let preferred = Algo { page: PageHmac::Sha1, kdf: KdfHmac::Sha512 };

        // Craft a synthetic encrypted page 1 with a valid PageHmac::Sha512 MAC.
        let mut page1 = [0x42u8; PAGE_SIZE];
        let salt = *b"0123456789abcdef";
        page1[..SALT_SIZE].copy_from_slice(&salt);

        let key = derive_key(pass, &salt, &actual);
        let mut hmac_salt = [0u8; SALT_SIZE];
        for i in 0..SALT_SIZE {
            hmac_salt[i] = salt[i] ^ HMAC_MASK;
        }
        let mut hmac_key = [0u8; KEY_SIZE];
        actual.pbkdf2(&key, &hmac_salt, FAST_ITER, &mut hmac_key);

        let reserve = actual.page.reserve();
        let data_end = PAGE_SIZE - reserve;
        let mut hmac_in = Vec::new();
        hmac_in.extend_from_slice(&page1[SALT_SIZE..data_end]);
        hmac_in.extend_from_slice(&page1[data_end..data_end + IV_SIZE]);
        hmac_in.extend_from_slice(&1u32.to_le_bytes());
        let mac = actual.page_hmac(&hmac_key, &hmac_in);
        page1[data_end + IV_SIZE..data_end + IV_SIZE + mac.len()].copy_from_slice(&mac);

        assert!(verify_key_page1(&page1, pass, &preferred).is_none());
        assert_eq!(resolve_algo_page1(&page1, pass, preferred), Some(actual));
    }

    #[test]
    fn wal_checksum_matches_sqlite() {
        let dir = std::env::temp_dir().join(format!("x_key_scanner_cksum_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("t.db");
        let _ = std::fs::remove_file(&db);
        let mut wal_path = db.as_os_str().to_os_string();
        wal_path.push("-wal");
        let wal_path = PathBuf::from(wal_path);

        // Keep the connection open: closing the last one checkpoints and
        // deletes the WAL we want to inspect.
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE t(x);",
        )
        .unwrap();
        for i in 0..64 {
            conn.execute("INSERT INTO t VALUES (?1)", [i]).unwrap();
        }
        let wal = std::fs::read(&wal_path).unwrap();
        drop(conn);

        let little_endian = match u32::from_be_bytes(wal[..4].try_into().unwrap()) {
            0x377f_0682 => true,
            0x377f_0683 => false,
            magic => panic!("unexpected WAL magic {magic:#x}"),
        };
        let mut running = wal_checksum([0, 0], [&wal[..24], &[]], little_endian);
        assert_eq!(
            running,
            [be_u32(&wal[24..28]).unwrap(), be_u32(&wal[28..32]).unwrap()],
            "wal header checksum"
        );

        let page_size = u32::from_be_bytes(wal[8..12].try_into().unwrap()) as usize;
        let frame = WAL_FRAME_HDR_SIZE + page_size;
        let frames = (wal.len() - WAL_HDR_SIZE) / frame;
        assert!(frames > 0, "the inserts should have produced WAL frames");
        for i in 0..frames {
            let off = WAL_HDR_SIZE + i * frame;
            let fh = &wal[off..off + WAL_FRAME_HDR_SIZE];
            let page = &wal[off + WAL_FRAME_HDR_SIZE..off + frame];
            running = wal_checksum(running, [&fh[..8], page], little_endian);
            assert_eq!(
                running,
                [be_u32(&fh[16..20]).unwrap(), be_u32(&fh[20..24]).unwrap()],
                "frame {} checksum",
                i + 1
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
