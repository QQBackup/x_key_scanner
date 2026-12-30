//! Relocate QQ NT's shifted 1 GiB lock-byte page (`262145 -> 262144`).
//!
//! Standard SQLite reserves a 512-byte OS locking range (`PENDING_BYTE`) at
//! physical file offset `0x4000_0000` (1 GiB). For 4096-byte pages starting at
//! offset 0, that falls on **page 262,145** (1-based), so standard SQLite leaves
//! page 262,145 empty and rejects any B-tree reference to it as
//! `database disk image is malformed`.
//!
//! QQ NT prepends a 1024-byte custom header (`EXT_HEADER`) before page 1, so
//! physical offset `0x4000_0000` lands inside logical **page 262,144** instead.
//! QQ's modified SQLite shifts its lock-byte page accordingly: page 262,144 is
//! left all-zero on disk, while real B-tree/overflow/freelist data is written to
//! page 262,145.
//!
//! After stripping the 1024-byte header, any database larger than 1 GiB (such as
//! `nt_msg.db` or `group_msg_fts.db`) has live data stranded on standard
//! SQLite's lock-byte page 262,145. This module locates the single structural
//! 4-byte reference to page 262,145 (in B-tree interior pointers, overflow
//! chains, or the freelist), moves page 262,145 into the unused page 262,144,
//! zeroes page 262,145, and updates that pointer so standard SQLite reads every
//! row cleanly.

use std::collections::{HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use crate::crypto::decrypt::PAGE_SIZE;

/// 1-based page number QQ NT leaves empty as its shifted 1 GiB lock-byte page.
pub const QQ_LOCK_PAGE: u32 = 262_144;
/// 1-based page number standard SQLite reserves as its 1 GiB lock-byte page.
pub const STD_LOCK_PAGE: u32 = 262_145;

/// Outcome of attempting to fix a shifted lock-byte page in a decrypted DB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockByteFix {
    /// No relocation needed (DB ≤ 1 GiB, or page 262,145 is already empty).
    NotNeeded,
    /// Successfully relocated `262145 -> 262144` and patched its reference.
    Relocated { ref_page: u32, kind: &'static str },
    /// Refused to mutate because the layout is unsupported or ambiguous.
    Skipped(String),
}

/// Relocate QQ NT's shifted lock-byte page (`262145 -> 262144`) in `db_path`.
///
/// Pass `dst_already_populated = true` when WAL checkpointing already wrote the
/// latest version of page 262,145 directly into page 262,144.
pub fn relocate_shifted_lockbyte(
    db_path: &Path,
    dst_already_populated: bool,
) -> io::Result<LockByteFix> {
    relocate_lockbyte_page(db_path, QQ_LOCK_PAGE, STD_LOCK_PAGE, dst_already_populated)
}

/// Parameterized core of [`relocate_shifted_lockbyte`], allowing unit tests to
/// exercise the exact same relocation logic on small synthetic SQLite databases
/// without allocating a 1 GiB file.
pub(crate) fn relocate_lockbyte_page(
    db_path: &Path,
    dst_pg: u32,
    src_pg: u32,
    dst_already_populated: bool,
) -> io::Result<LockByteFix> {
    let mut f = OpenOptions::new().read(true).write(true).open(db_path)?;
    let file_len = f.metadata()?.len();
    let total_pages = (file_len / PAGE_SIZE as u64) as u32;
    if total_pages < src_pg || dst_pg < 2 || src_pg < 2 || dst_pg == src_pg {
        return Ok(LockByteFix::NotNeeded);
    }

    let mut hdr = [0u8; 100];
    f.read_exact(&mut hdr)?;
    if &hdr[..16] != b"SQLite format 3\0" {
        return Ok(LockByteFix::Skipped("非标准明文 SQLite 头".to_string()));
    }
    let page_size = u16::from_be_bytes([hdr[16], hdr[17]]) as usize;
    if page_size != PAGE_SIZE {
        return Ok(LockByteFix::Skipped(format!("不支持的页大小 {page_size}")));
    }
    let auto_vacuum = u32::from_be_bytes(hdr[52..56].try_into().unwrap());
    if auto_vacuum != 0 {
        return Ok(LockByteFix::Skipped(
            "数据库启用了 auto_vacuum（含 ptrmap 页），跳过自动搬迁".to_string(),
        ));
    }
    let reserved = hdr[20] as usize;
    if reserved >= PAGE_SIZE.saturating_sub(480) {
        return Ok(LockByteFix::Skipped(format!("异常的页保留字节数 {reserved}")));
    }
    let usable = PAGE_SIZE - reserved;
    let freelist_trunk = u32::from_be_bytes(hdr[32..36].try_into().unwrap());

    let src_buf = read_page(&mut f, src_pg)?;
    if !dst_already_populated {
        if src_buf.iter().all(|&b| b == 0) {
            return Ok(LockByteFix::NotNeeded);
        }
        let dst_buf = read_page(&mut f, dst_pg)?;
        if !dst_buf.iter().all(|&b| b == 0) {
            return Ok(LockByteFix::Skipped(format!(
                "目标页 {dst_pg} 非空，无法安全搬迁第 {src_pg} 页"
            )));
        }
    }

    let roots = read_root_pages(db_path)?;
    if roots.contains(&src_pg) {
        return Ok(LockByteFix::Skipped(format!(
            "第 {src_pg} 页是表或索引的根页，跳过自动搬迁"
        )));
    }

    let mut refs: Vec<(u32, usize, &'static str)> = Vec::new();

    // 1) Freelist head / trunk chain / leaf entries.
    find_freelist_refs(&mut f, freelist_trunk, total_pages, src_pg, &mut refs)?;

    // 2) Fast B-tree interior pass: exploits the B-tree equal-leaf-depth
    //    invariant by probing a single child of each interior page to detect
    //    bottom-level interior pages, avoiding reads of leaf pages (~50 ms on
    //    multi-GB databases).
    if refs.is_empty() {
        find_btree_interior_refs(&mut f, &roots, total_pages, src_pg, &mut refs)?;
    }

    // 3) Fallback overflow pass: only runs if `src_pg` was not a freelist page
    //    or B-tree child (i.e. `src_pg` is an overflow payload page).
    if refs.is_empty() {
        find_overflow_refs(&mut f, &roots, total_pages, usable, src_pg, &mut refs)?;
    }

    if refs.is_empty() {
        return Ok(LockByteFix::Skipped(format!(
            "未在 B-Tree / 溢出链 / 空闲列表中找到对第 {src_pg} 页的引用"
        )));
    }
    if refs.len() > 1 {
        return Ok(LockByteFix::Skipped(format!(
            "发现 {} 处对第 {src_pg} 页的引用，跳过自动搬迁",
            refs.len()
        )));
    }

    let (ref_page, ref_off, kind) = refs[0];
    if !dst_already_populated {
        write_page(&mut f, dst_pg, &src_buf)?;
    }
    write_page(&mut f, src_pg, &[0u8; PAGE_SIZE])?;
    f.seek(SeekFrom::Start(
        (ref_page as u64 - 1) * PAGE_SIZE as u64 + ref_off as u64,
    ))?;
    f.write_all(&dst_pg.to_be_bytes())?;
    f.flush()?;

    Ok(LockByteFix::Relocated { ref_page, kind })
}

fn read_page(f: &mut File, pg: u32) -> io::Result<[u8; PAGE_SIZE]> {
    let mut buf = [0u8; PAGE_SIZE];
    f.seek(SeekFrom::Start((pg as u64 - 1) * PAGE_SIZE as u64))?;
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_page(f: &mut File, pg: u32, buf: &[u8; PAGE_SIZE]) -> io::Result<()> {
    f.seek(SeekFrom::Start((pg as u64 - 1) * PAGE_SIZE as u64))?;
    f.write_all(buf)
}

/// Read all positive `rootpage` values from `sqlite_master` (plus page 1).
fn read_root_pages(db_path: &Path) -> io::Result<Vec<u32>> {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| io::Error::other(format!("打开 SQLite 读取 sqlite_master 失败：{e}")))?;
    let mut stmt = conn
        .prepare("SELECT rootpage FROM sqlite_master WHERE rootpage IS NOT NULL AND rootpage > 0")
        .map_err(|e| io::Error::other(format!("查询 sqlite_master 失败：{e}")))?;
    let mut seen = HashSet::new();
    let mut roots = vec![1u32];
    seen.insert(1u32);
    let rows = stmt
        .query_map([], |row| row.get::<_, i64>(0))
        .map_err(|e| io::Error::other(format!("读取 sqlite_master 失败：{e}")))?;
    for r in rows {
        let rp = r.map_err(|e| io::Error::other(format!("读取 rootpage 失败：{e}")))?;
        if let Ok(pg) = u32::try_from(rp)
            && seen.insert(pg)
        {
            roots.push(pg);
        }
    }
    Ok(roots)
}

fn find_freelist_refs(
    f: &mut File,
    freelist_trunk: u32,
    total_pages: u32,
    target: u32,
    refs: &mut Vec<(u32, usize, &'static str)>,
) -> io::Result<()> {
    if freelist_trunk == 0 {
        return Ok(());
    }
    if freelist_trunk == target {
        refs.push((1, 32, "freelist-head"));
        return Ok(());
    }
    let mut visited = HashSet::new();
    let mut trunk = freelist_trunk;
    while trunk != 0 && trunk <= total_pages && visited.insert(trunk) {
        let buf = read_page(f, trunk)?;
        let next = u32::from_be_bytes(buf[0..4].try_into().unwrap());
        let leaf_cnt = u32::from_be_bytes(buf[4..8].try_into().unwrap()) as usize;
        if next == target {
            refs.push((trunk, 0, "freelist-trunk"));
        }
        let max_leaves = (PAGE_SIZE - 8) / 4;
        for i in 0..leaf_cnt.min(max_leaves) {
            let off = 8 + i * 4;
            let leaf = u32::from_be_bytes(buf[off..off + 4].try_into().unwrap());
            if leaf == target {
                refs.push((trunk, off, "freelist-leaf"));
            }
        }
        trunk = next;
    }
    Ok(())
}

fn find_btree_interior_refs(
    f: &mut File,
    roots: &[u32],
    total_pages: u32,
    target: u32,
    refs: &mut Vec<(u32, usize, &'static str)>,
) -> io::Result<()> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    for &r in roots {
        if r >= 1 && r <= total_pages && visited.insert(r) {
            queue.push_back(r);
        }
    }

    while let Some(pg) = queue.pop_front() {
        let buf = read_page(f, pg)?;
        let hdr_off = if pg == 1 { 100 } else { 0 };
        let ptype = buf[hdr_off];
        if ptype != 0x02 && ptype != 0x05 {
            continue;
        }

        let ncells = u16::from_be_bytes([buf[hdr_off + 3], buf[hdr_off + 4]]) as usize;
        let rc = u32::from_be_bytes(buf[hdr_off + 8..hdr_off + 12].try_into().unwrap());
        let mut children = Vec::with_capacity(ncells + 1);
        if rc == target {
            refs.push((pg, hdr_off + 8, "btree-right-child"));
        } else if rc >= 1 && rc <= total_pages {
            children.push(rc);
        }

        for ci in 0..ncells {
            let ptr_off = hdr_off + 12 + ci * 2;
            if ptr_off + 2 > PAGE_SIZE {
                break;
            }
            let coff = u16::from_be_bytes([buf[ptr_off], buf[ptr_off + 1]]) as usize;
            if coff + 4 > PAGE_SIZE {
                continue;
            }
            let child = u32::from_be_bytes(buf[coff..coff + 4].try_into().unwrap());
            if child == target {
                refs.push((pg, coff, "btree-child"));
            } else if child >= 1 && child <= total_pages {
                children.push(child);
            }
        }

        // B-tree invariant: all children of an interior page have the same
        // height. Probing a single child tells us whether this interior page
        // sits directly above leaves, letting us skip reading every leaf page.
        if let Some(&probe) = children.first() {
            let probe_buf = read_page(f, probe)?;
            let probe_type = probe_buf[if probe == 1 { 100 } else { 0 }];
            if probe_type == 0x02 || probe_type == 0x05 {
                for c in children {
                    if visited.insert(c) {
                        queue.push_back(c);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Read an unsigned SQLite varint (up to 9 bytes) starting at `buf[pos..]`.
/// Returns `(value, next_pos)`.
fn read_varint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for i in 0..9 {
        let b = *buf.get(pos)?;
        pos += 1;
        if i == 8 {
            val = (val << 8) | u64::from(b);
            return Some((val, pos));
        }
        val = (val << 7) | u64::from(b & 0x7f);
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
    }
    Some((val, pos))
}

/// Compute the byte offset of a cell's 4-byte `first_overflow_page` pointer
/// within `buf`, if the cell spills to an overflow chain.
fn cell_overflow_ptr_offset(buf: &[u8], ptype: u8, coff: usize, usable: usize) -> Option<usize> {
    let (payload_len, body_start, max_local) = match ptype {
        0x0d => {
            // Table leaf: varint(payload_len), varint(rowid), payload, [overflow_pg]
            let (p, pos) = read_varint(buf, coff)?;
            let (_, body) = read_varint(buf, pos)?;
            (p as usize, body, usable.saturating_sub(35))
        }
        0x0a => {
            // Index leaf: varint(payload_len), payload, [overflow_pg]
            let (p, body) = read_varint(buf, coff)?;
            (p as usize, body, ((usable - 12) * 64 / 255).saturating_sub(23))
        }
        0x02 => {
            // Index interior: u32(left_child), varint(payload_len), payload, [overflow_pg]
            let (p, body) = read_varint(buf, coff + 4)?;
            (p as usize, body, ((usable - 12) * 64 / 255).saturating_sub(23))
        }
        _ => return None,
    };

    if payload_len <= max_local {
        return None;
    }
    let min_local = ((usable - 12) * 32 / 255).saturating_sub(23);
    let k = min_local + ((payload_len - min_local) % (usable - 4));
    let local_len = if k <= max_local { k } else { min_local };
    let ov_off = body_start.checked_add(local_len)?;
    (ov_off + 4 <= PAGE_SIZE).then_some(ov_off)
}

fn find_overflow_refs(
    f: &mut File,
    roots: &[u32],
    total_pages: u32,
    usable: usize,
    target: u32,
    refs: &mut Vec<(u32, usize, &'static str)>,
) -> io::Result<()> {
    let mut visited_btree = vec![false; total_pages as usize + 1];
    let mut visited_ov = HashSet::new();
    let mut stack = Vec::new();
    for &r in roots {
        if r >= 1 && r <= total_pages && !visited_btree[r as usize] {
            visited_btree[r as usize] = true;
            stack.push(r);
        }
    }

    while let Some(pg) = stack.pop() {
        let buf = read_page(f, pg)?;
        let hdr_off = if pg == 1 { 100 } else { 0 };
        let ptype = buf[hdr_off];
        if !matches!(ptype, 0x02 | 0x05 | 0x0a | 0x0d) {
            continue;
        }
        let is_interior = ptype == 0x02 || ptype == 0x05;
        let ncells = u16::from_be_bytes([buf[hdr_off + 3], buf[hdr_off + 4]]) as usize;
        let ptr_array = hdr_off + if is_interior { 12 } else { 8 };

        if is_interior {
            let rc = u32::from_be_bytes(buf[hdr_off + 8..hdr_off + 12].try_into().unwrap());
            if rc >= 1 && rc <= total_pages && rc != target && !visited_btree[rc as usize] {
                visited_btree[rc as usize] = true;
                stack.push(rc);
            }
        }

        for ci in 0..ncells {
            let ptr_off = ptr_array + ci * 2;
            if ptr_off + 2 > PAGE_SIZE {
                break;
            }
            let coff = u16::from_be_bytes([buf[ptr_off], buf[ptr_off + 1]]) as usize;
            if is_interior && coff + 4 <= PAGE_SIZE {
                let child = u32::from_be_bytes(buf[coff..coff + 4].try_into().unwrap());
                if child >= 1
                    && child <= total_pages
                    && child != target
                    && !visited_btree[child as usize]
                {
                    visited_btree[child as usize] = true;
                    stack.push(child);
                }
            }

            if let Some(ov_off) = cell_overflow_ptr_offset(&buf, ptype, coff, usable) {
                let first_ov = u32::from_be_bytes(buf[ov_off..ov_off + 4].try_into().unwrap());
                if first_ov == target {
                    refs.push((pg, ov_off, "overflow-head"));
                } else {
                    let mut cur = first_ov;
                    while cur >= 1 && cur <= total_pages && visited_ov.insert(cur) {
                        let ov_buf = read_page(f, cur)?;
                        let next = u32::from_be_bytes(ov_buf[0..4].try_into().unwrap());
                        if next == target {
                            refs.push((cur, 0, "overflow-next"));
                            break;
                        }
                        cur = next;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn temp_db(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        p.push(format!("xks_lockbyte_{tag}_{}_{n}.db", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    /// Append a zeroed unused page to `db` (simulating QQ's empty page 262,144)
    /// and bump `page_count` in the SQLite header so `dst_pg` is valid and empty.
    fn append_zero_page(db: &Path) -> u32 {
        let mut bytes = std::fs::read(db).unwrap();
        let new_pg = (bytes.len() / PAGE_SIZE) as u32 + 1;
        bytes.extend_from_slice(&[0u8; PAGE_SIZE]);
        bytes[28..32].copy_from_slice(&new_pg.to_be_bytes());
        std::fs::write(db, &bytes).unwrap();
        new_pg
    }

    fn integrity_ok(db: &Path) {
        let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let res: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
        assert_eq!(res, "ok");
    }

    #[test]
    fn relocates_btree_leaf_page() {
        let db = temp_db("btree_leaf");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "PRAGMA page_size=4096; PRAGMA auto_vacuum=NONE; \
                 CREATE TABLE msgs(id INTEGER PRIMARY KEY, body TEXT);",
            )
            .unwrap();
            for i in 0..400 {
                conn.execute("INSERT INTO msgs VALUES (?1, ?2)", (i, "x".repeat(120)))
                    .unwrap();
            }
        }
        // Find a leaf page (0x0d) that is not a root page.
        let bytes = std::fs::read(&db).unwrap();
        let total = (bytes.len() / PAGE_SIZE) as u32;
        let leaf_pg = (3..=total)
            .find(|&pg| bytes[(pg as usize - 1) * PAGE_SIZE] == 0x0d)
            .expect("multi-page table must have a leaf page");
        let empty_pg = append_zero_page(&db);

        let fix = relocate_lockbyte_page(&db, empty_pg, leaf_pg, false).unwrap();
        assert!(matches!(fix, LockByteFix::Relocated { .. }), "got {fix:?}");

        // Relocated slot holds data; old slot is now all-zero.
        let after = std::fs::read(&db).unwrap();
        assert!(after[(leaf_pg as usize - 1) * PAGE_SIZE..leaf_pg as usize * PAGE_SIZE]
            .iter()
            .all(|&b| b == 0));

        // Zeroed old page is no longer referenced, so SQLite passes integrity_check
        // (aside from SQLite noting the intentionally unused zero page, which in
        // production is page 262,145 = PENDING_BYTE_PAGE so SQLite expects it empty).
        let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let count: i64 = conn.query_row("SELECT count(*) FROM msgs", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 400);
        let sample: String = conn
            .query_row("SELECT body FROM msgs WHERE id = 200", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sample, "x".repeat(120));
        drop(conn);
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn relocates_overflow_chain_page() {
        let db = temp_db("overflow");
        let big_payload = "A".repeat(16_000); // spans ~4 overflow pages
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "PRAGMA page_size=4096; PRAGMA auto_vacuum=NONE; \
                 CREATE TABLE blobs(id INTEGER PRIMARY KEY, data TEXT);",
            )
            .unwrap();
            conn.execute("INSERT INTO blobs VALUES (1, ?1)", [&big_payload])
                .unwrap();
        }
        // Page 3+ are overflow pages for the 16 KB row (page 1 = master, page 2 = leaf).
        let bytes = std::fs::read(&db).unwrap();
        let total = (bytes.len() / PAGE_SIZE) as u32;
        assert!(total >= 5, "expected overflow pages, got {total}");
        let ov_head = 3u32;
        let ov_next = 4u32;

        // Relocate the first overflow page, then relocate a chained next overflow page.
        let empty1 = append_zero_page(&db);
        let fix1 = relocate_lockbyte_page(&db, empty1, ov_head, false).unwrap();
        assert_eq!(fix1, LockByteFix::Relocated { ref_page: 2, kind: "overflow-head" });

        let empty2 = append_zero_page(&db);
        let fix2 = relocate_lockbyte_page(&db, empty2, ov_next, false).unwrap();
        assert_eq!(fix2, LockByteFix::Relocated { ref_page: empty1, kind: "overflow-next" });

        let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let got: String = conn
            .query_row("SELECT data FROM blobs WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(got, big_payload);
        drop(conn);
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn relocates_freelist_leaf_page() {
        let db = temp_db("freelist");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "PRAGMA page_size=4096; PRAGMA auto_vacuum=NONE; \
                 CREATE TABLE tmp(id INTEGER PRIMARY KEY, data TEXT);",
            )
            .unwrap();
            for i in 0..100 {
                conn.execute("INSERT INTO tmp VALUES (?1, ?2)", (i, "z".repeat(200)))
                    .unwrap();
            }
            conn.execute("DELETE FROM tmp", []).unwrap();
        }
        let bytes = std::fs::read(&db).unwrap();
        let trunk = u32::from_be_bytes(bytes[32..36].try_into().unwrap());
        assert!(trunk > 0, "delete should create a freelist trunk");
        let trunk_off = (trunk as usize - 1) * PAGE_SIZE;
        let leaf_cnt = u32::from_be_bytes(bytes[trunk_off + 4..trunk_off + 8].try_into().unwrap());
        assert!(leaf_cnt > 0);
        let free_leaf =
            u32::from_be_bytes(bytes[trunk_off + 8..trunk_off + 12].try_into().unwrap());

        let empty_pg = append_zero_page(&db);
        let fix = relocate_lockbyte_page(&db, empty_pg, free_leaf, false).unwrap();
        assert_eq!(
            fix,
            LockByteFix::Relocated { ref_page: trunk, kind: "freelist-leaf" }
        );
        // Verify freelist pointer now points to `empty_pg`.
        let after = std::fs::read(&db).unwrap();
        let patched =
            u32::from_be_bytes(after[trunk_off + 8..trunk_off + 12].try_into().unwrap());
        assert_eq!(patched, empty_pg);
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn skips_when_auto_vacuum_is_enabled() {
        let db = temp_db("autovacuum");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "PRAGMA page_size=4096; PRAGMA auto_vacuum=FULL; \
                 CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);",
            )
            .unwrap();
            for i in 0..80 {
                conn.execute("INSERT INTO t VALUES (?1, ?2)", (i, "v".repeat(200)))
                    .unwrap();
            }
        }
        let empty_pg = append_zero_page(&db);
        let fix = relocate_lockbyte_page(&db, empty_pg, 3, false).unwrap();
        assert!(matches!(fix, LockByteFix::Skipped(_)), "got {fix:?}");
        // File was not corrupted.
        let mut bytes = std::fs::read(&db).unwrap();
        bytes.truncate(bytes.len() - PAGE_SIZE);
        let orig_pages = (bytes.len() / PAGE_SIZE) as u32;
        bytes[28..32].copy_from_slice(&orig_pages.to_be_bytes());
        std::fs::write(&db, &bytes).unwrap();
        integrity_ok(&db);
        let _ = std::fs::remove_file(&db);
    }
}
