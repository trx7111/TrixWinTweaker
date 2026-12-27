use std::collections::HashMap;
use std::fs::{self, File};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::MapColorScheme;
use crate::disk_analyzer::model::{
    ExtRegistry, FileNode, ScanEngine, ScanSnapshot, SizeMode, StringPool, NO_NODE,
};

const SNAP_MAGIC: &[u8; 8] = b"TRIXSN01";
const SNAP_VERSION: u32 = 1;
const MAX_DIFF_ENTRIES: usize = 50_000;

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let len = u32::try_from(b.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&b[..len as usize]);
}

fn read_u16(data: &[u8], pos: &mut usize) -> Result<u16, String> {
    let slice = data
        .get(*pos..*pos + 2)
        .ok_or_else(|| "Файл снимка повреждён (u16).".to_string())?;
    *pos += 2;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32, String> {
    let slice = data
        .get(*pos..*pos + 4)
        .ok_or_else(|| "Файл снимка повреждён (u32).".to_string())?;
    *pos += 4;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(data: &[u8], pos: &mut usize) -> Result<u64, String> {
    let slice = data
        .get(*pos..*pos + 8)
        .ok_or_else(|| "Файл снимка повреждён (u64).".to_string())?;
    *pos += 8;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_str(data: &[u8], pos: &mut usize) -> Result<String, String> {
    let len = read_u32(data, pos)? as usize;
    let slice = data
        .get(*pos..*pos + len)
        .ok_or_else(|| "Файл снимка повреждён (str).".to_string())?;
    *pos += len;
    String::from_utf8(slice.to_vec()).map_err(|_| "Некорректная UTF-8 строка в снимке.".to_string())
}

/// Saves a `ScanSnapshot` into a compact Zstandard-compressed `.zst` file using pure-Rust `zstd-native`.
pub fn save_snapshot_zst(snap: &ScanSnapshot, path: &Path) -> Result<u64, String> {
    let mut raw: Vec<u8> = Vec::with_capacity(snap.nodes.len().saturating_mul(36) + 1024);
    let created_unix = current_unix_secs();

    raw.extend_from_slice(SNAP_MAGIC);
    raw.extend_from_slice(&SNAP_VERSION.to_le_bytes());
    raw.extend_from_slice(&created_unix.to_le_bytes());
    push_str(&mut raw, &snap.target_label);
    push_str(&mut raw, &snap.root_path);
    raw.extend_from_slice(&snap.volume_total_bytes.to_le_bytes());
    raw.extend_from_slice(&snap.volume_free_bytes.to_le_bytes());
    raw.extend_from_slice(&snap.scanned_files.to_le_bytes());
    raw.extend_from_slice(&snap.scanned_dirs.to_le_bytes());
    raw.extend_from_slice(&snap.cloud_placeholders.to_le_bytes());
    raw.extend_from_slice(&snap.hardlink_dups.to_le_bytes());

    let node_count = u32::try_from(snap.nodes.len()).unwrap_or(0);
    raw.extend_from_slice(&node_count.to_le_bytes());

    // Store each node's UTF-8 name sequentially in a clean reconstructed string pool
    let mut pool_bytes: Vec<u8> = Vec::with_capacity(snap.nodes.len().saturating_mul(14));
    let mut packed_nodes: Vec<u8> = Vec::with_capacity((node_count as usize).saturating_mul(34));

    for node in snap.nodes.iter().take(node_count as usize) {
        let name = snap.strings.get(node.name_off, node.name_len);
        let nb = name.as_bytes();
        let clipped_len = nb.len().min(u16::MAX as usize);
        let mut safe_len = clipped_len;
        while safe_len > 0 && !name.is_char_boundary(safe_len) {
            safe_len -= 1;
        }
        let off = u32::try_from(pool_bytes.len()).unwrap_or(0);
        if off as usize == pool_bytes.len() {
            pool_bytes.extend_from_slice(&nb[..safe_len]);
        }
        // 34 bytes per node: parent(4) + name_off(4) + name_len(2) + flags(2) + win_attrs(2) + modified(4) + logical(8) + physical(8)
        packed_nodes.extend_from_slice(&node.parent.to_le_bytes());
        packed_nodes.extend_from_slice(&off.to_le_bytes());
        packed_nodes.extend_from_slice(&(safe_len as u16).to_le_bytes());
        packed_nodes.extend_from_slice(&node.flags.to_le_bytes());
        packed_nodes.extend_from_slice(&node.win_attrs.to_le_bytes());
        packed_nodes.extend_from_slice(&node.modified_unix.to_le_bytes());
        packed_nodes.extend_from_slice(&node.logical_size.to_le_bytes());
        packed_nodes.extend_from_slice(&node.physical_size.to_le_bytes());
    }

    let pool_len = u32::try_from(pool_bytes.len()).unwrap_or(0);
    raw.extend_from_slice(&pool_len.to_le_bytes());
    raw.extend_from_slice(&pool_bytes[..pool_len as usize]);
    raw.extend_from_slice(&packed_nodes);

    let compressed = zstd_native::compress(&raw, 3)
        .map_err(|e| format!("Ошибка сжатия снимка Zstd: {e}"))?;
    fs::write(path, &compressed).map_err(|e| format!("Не удалось записать файл снимка: {e}"))?;
    Ok(compressed.len() as u64)
}

/// Loads a `.zst` snapshot via `memmap2` (with `fs::read` fallback) and rebuilds its tree & colors.
pub fn load_snapshot_zst(
    path: &Path,
    scheme: MapColorScheme,
) -> Result<(ScanSnapshot, u64), String> {
    let file = File::open(path).map_err(|e| format!("Не удалось открыть снимок: {e}"))?;
    let mmap_opt = unsafe { memmap2::Mmap::map(&file).ok() };
    let owned_fallback;
    let file_bytes: &[u8] = if let Some(ref mm) = mmap_opt {
        mm
    } else {
        owned_fallback =
            fs::read(path).map_err(|e| format!("Не удалось прочитать снимок: {e}"))?;
        &owned_fallback
    };

    let raw = zstd_native::decompress(file_bytes)
        .map_err(|e| format!("Не удалось распаковать .zst снимок: {e}"))?;
    drop(mmap_opt);

    let mut pos = 0usize;
    let magic = raw
        .get(pos..pos + 8)
        .ok_or_else(|| "Файл не является снимком TrixWinTweaker.".to_string())?;
    pos += 8;
    if magic != SNAP_MAGIC {
        return Err("Неизвестный формат файла снимка.".to_string());
    }
    let version = read_u32(&raw, &mut pos)?;
    if version != SNAP_VERSION {
        return Err(format!("Неподдерживаемая версия снимка: {version}."));
    }

    let created_unix = read_u64(&raw, &mut pos)?;
    let target_label = read_str(&raw, &mut pos)?;
    let root_path = read_str(&raw, &mut pos)?;
    let volume_total_bytes = read_u64(&raw, &mut pos)?;
    let volume_free_bytes = read_u64(&raw, &mut pos)?;
    let scanned_files = read_u64(&raw, &mut pos)?;
    let scanned_dirs = read_u64(&raw, &mut pos)?;
    let cloud_placeholders = read_u64(&raw, &mut pos)?;
    let hardlink_dups = read_u64(&raw, &mut pos)?;
    let node_count = read_u32(&raw, &mut pos)? as usize;

    let pool_len = read_u32(&raw, &mut pos)? as usize;
    let pool_slice = raw
        .get(pos..pos + pool_len)
        .ok_or_else(|| "Файл снимка повреждён (pool).".to_string())?;
    pos += pool_len;
    let pool_str = std::str::from_utf8(pool_slice)
        .map_err(|_| "Повреждённый пул строк в снимке.".to_string())?;

    let mut strings = StringPool::with_capacity(pool_len);
    let mut nodes = Vec::with_capacity(node_count);
    let mut ext_reg = ExtRegistry::default();

    for _ in 0..node_count {
        let parent = read_u32(&raw, &mut pos)?;
        let raw_off = read_u32(&raw, &mut pos)? as usize;
        let raw_len = read_u16(&raw, &mut pos)? as usize;
        let flags = read_u16(&raw, &mut pos)?;
        let win_attrs = read_u16(&raw, &mut pos)?;
        let modified_unix = read_u32(&raw, &mut pos)?;
        let logical_size = read_u64(&raw, &mut pos)?;
        let physical_size = read_u64(&raw, &mut pos)?;

        let name = pool_str
            .get(raw_off..raw_off.saturating_add(raw_len))
            .unwrap_or("");
        let (name_off, name_len) = strings.push(name);
        let is_dir = (flags & crate::disk_analyzer::model::node_flags::DIR) != 0;
        let is_dup = (flags & crate::disk_analyzer::model::node_flags::HARDLINK_DUP) != 0;
        let ext_id = if is_dir {
            0
        } else {
            let eid = ext_reg.intern(name);
            if !is_dup {
                ext_reg.add_file(eid, physical_size, logical_size);
            }
            eid
        };
        nodes.push(FileNode {
            parent: if parent == NO_NODE || (parent as usize) < node_count {
                parent
            } else {
                0
            },
            children_start: 0,
            children_len: 0,
            name_off,
            name_len,
            ext_id,
            flags,
            win_attrs,
            logical_size,
            physical_size,
            file_count: 0,
            dir_count: 0,
            modified_unix,
            file_index: 0,
        });
    }

    let mut snap = ScanSnapshot {
        target_label,
        root_path,
        scan_engine: ScanEngine::CsvImport,
        is_complete: true,
        is_cancelled: false,
        error: None,
        elapsed_ms: 0,
        scanned_files,
        scanned_dirs,
        skipped_errors: 0,
        cloud_placeholders,
        hardlink_dups,
        volume_total_bytes,
        volume_free_bytes,
        nodes,
        children: Vec::new(),
        strings,
        ext_stats: ext_reg.stats,
        ext_order_phys: Vec::new(),
        ext_order_log: Vec::new(),
    };
    snap.finalize_tree_with_scheme(scheme);
    Ok((snap, created_unix))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    Added,
    Removed,
    Grown,
    Shrunk,
}

#[derive(Debug, Clone)]
pub struct DiffEntry {
    pub path: String,
    #[allow(dead_code)]
    pub is_dir: bool,
    pub kind: DiffKind,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub delta_bytes: i64,
}

#[derive(Debug, Clone)]
pub struct DiffReport {
    pub before_label: String,
    pub after_label: String,
    pub total_before: u64,
    pub total_after: u64,
    pub delta_bytes: i64,
    pub added_count: usize,
    pub removed_count: usize,
    pub grown_count: usize,
    pub shrunk_count: usize,
    pub file_entries: Vec<DiffEntry>,
    pub dir_entries: Vec<DiffEntry>,
}

fn collect_paths_sizes(
    snap: &ScanSnapshot,
    size_mode: SizeMode,
) -> (HashMap<String, (String, u64)>, HashMap<String, (String, u64)>) {
    let mut files = HashMap::with_capacity(snap.scanned_files as usize);
    let mut dirs = HashMap::with_capacity(snap.scanned_dirs as usize + 1);
    if snap.nodes.is_empty() {
        return (files, dirs);
    }

    let root_name = snap.node_name(0);
    let root_str = if root_name.is_empty() {
        snap.root_path.clone()
    } else {
        root_name.to_string()
    };

    let mut stack: Vec<(u32, String)> = vec![(0, root_str)];
    while let Some((nid, cur_path)) = stack.pop() {
        let Some(node) = snap.nodes.get(nid as usize) else {
            continue;
        };
        let sz = node.size(size_mode);
        let key = cur_path.to_ascii_lowercase();
        if node.is_dir() {
            dirs.insert(key, (cur_path.clone(), sz));
            for &cid in snap.node_children(nid) {
                let cname = snap.node_name(cid);
                let mut child_path = String::with_capacity(cur_path.len() + cname.len() + 1);
                child_path.push_str(&cur_path);
                if !child_path.is_empty() && !child_path.ends_with('\\') && !child_path.ends_with('/') {
                    child_path.push('\\');
                }
                child_path.push_str(cname);
                stack.push((cid, child_path));
            }
        } else {
            files.insert(key, (cur_path, sz));
        }
    }
    (files, dirs)
}

fn build_diff_list(
    before: &HashMap<String, (String, u64)>,
    after: &HashMap<String, (String, u64)>,
    is_dir: bool,
) -> (Vec<DiffEntry>, usize, usize, usize, usize) {
    let mut out = Vec::new();
    let mut added = 0usize;
    let mut removed = 0usize;
    let mut grown = 0usize;
    let mut shrunk = 0usize;

    for (k, (path_a, sz_a)) in after {
        match before.get(k) {
            None => {
                if *sz_a > 0 {
                    added += 1;
                    out.push(DiffEntry {
                        path: path_a.clone(),
                        is_dir,
                        kind: DiffKind::Added,
                        before_bytes: 0,
                        after_bytes: *sz_a,
                        delta_bytes: (*sz_a).min(i64::MAX as u64) as i64,
                    });
                }
            }
            Some((_, sz_b)) => {
                if sz_a != sz_b {
                    let delta = (*sz_a as i128 - *sz_b as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
                    let kind = if delta > 0 {
                        grown += 1;
                        DiffKind::Grown
                    } else {
                        shrunk += 1;
                        DiffKind::Shrunk
                    };
                    out.push(DiffEntry {
                        path: path_a.clone(),
                        is_dir,
                        kind,
                        before_bytes: *sz_b,
                        after_bytes: *sz_a,
                        delta_bytes: delta,
                    });
                }
            }
        }
    }

    for (k, (path_b, sz_b)) in before {
        if !after.contains_key(k) && *sz_b > 0 {
            removed += 1;
            out.push(DiffEntry {
                path: path_b.clone(),
                is_dir,
                kind: DiffKind::Removed,
                before_bytes: *sz_b,
                after_bytes: 0,
                delta_bytes: -((*sz_b).min(i64::MAX as u64) as i64),
            });
        }
    }

    out.sort_unstable_by(|a, b| {
        b.delta_bytes
            .unsigned_abs()
            .cmp(&a.delta_bytes.unsigned_abs())
    });
    if out.len() > MAX_DIFF_ENTRIES {
        out.truncate(MAX_DIFF_ENTRIES);
    }
    (out, added, removed, grown, shrunk)
}

pub fn compute_diff(
    before: &ScanSnapshot,
    after: &ScanSnapshot,
    size_mode: SizeMode,
) -> DiffReport {
    let (b_files, b_dirs) = collect_paths_sizes(before, size_mode);
    let (a_files, a_dirs) = collect_paths_sizes(after, size_mode);

    let (file_entries, added_count, removed_count, grown_count, shrunk_count) =
        build_diff_list(&b_files, &a_files, false);
    let (dir_entries, _, _, _, _) = build_diff_list(&b_dirs, &a_dirs, true);

    let total_before = before.root_size(size_mode);
    let total_after = after.root_size(size_mode);
    let delta_bytes =
        (total_after as i128 - total_before as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64;

    DiffReport {
        before_label: before.target_label.clone(),
        after_label: after.target_label.clone(),
        total_before,
        total_after,
        delta_bytes,
        added_count,
        removed_count,
        grown_count,
        shrunk_count,
        file_entries,
        dir_entries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_analyzer::model::node_flags;

    fn make_snap(files: &[(&str, u64)]) -> ScanSnapshot {
        let mut pool = StringPool::default();
        let (roff, rlen) = pool.push("C:");
        let mut ext = ExtRegistry::default();
        let mut nodes = vec![FileNode {
            parent: NO_NODE,
            name_off: roff,
            name_len: rlen,
            flags: node_flags::DIR,
            ..Default::default()
        }];
        for &(name, sz) in files {
            let (off, len) = pool.push(name);
            let eid = ext.intern(name);
            ext.add_file(eid, sz, sz);
            nodes.push(FileNode {
                parent: 0,
                name_off: off,
                name_len: len,
                ext_id: eid,
                logical_size: sz,
                physical_size: sz,
                ..Default::default()
            });
        }
        let mut s = ScanSnapshot {
            target_label: "[C:]".into(),
            root_path: "C:\\".into(),
            scan_engine: ScanEngine::NtfsMft,
            is_complete: true,
            is_cancelled: false,
            error: None,
            elapsed_ms: 1,
            scanned_files: files.len() as u64,
            scanned_dirs: 0,
            skipped_errors: 0,
            cloud_placeholders: 0,
            hardlink_dups: 0,
            volume_total_bytes: 100_000,
            volume_free_bytes: 50_000,
            nodes,
            children: Vec::new(),
            strings: pool,
            ext_stats: ext.stats,
            ext_order_phys: Vec::new(),
            ext_order_log: Vec::new(),
        };
        s.finalize_tree();
        s
    }

    #[test]
    fn roundtrips_zst_snapshot_and_computes_diff() {
        let before = make_snap(&[("keep.txt", 100), ("grow.log", 200), ("shrink.bin", 500), ("gone.tmp", 300)]);
        let after = make_snap(&[("keep.txt", 100), ("grow.log", 450), ("shrink.bin", 120), ("new.mkv", 1000)]);

        let path = std::env::temp_dir().join(format!("trix_snap_test_{}.zst", std::process::id()));
        let saved_bytes = save_snapshot_zst(&before, &path).expect("save zst");
        assert!(saved_bytes > 0);
        let (loaded, ts) = load_snapshot_zst(&path, MapColorScheme::ClassicWiz).expect("load zst");
        let _ = fs::remove_file(&path);

        assert!(ts > 0);
        assert_eq!(loaded.scanned_files, before.scanned_files);
        assert_eq!(loaded.root_size(SizeMode::Physical), 1100);

        let diff = compute_diff(&loaded, &after, SizeMode::Physical);
        assert_eq!(diff.added_count, 1);
        assert_eq!(diff.removed_count, 1);
        assert_eq!(diff.grown_count, 1);
        assert_eq!(diff.shrunk_count, 1);
        assert_eq!(diff.delta_bytes, 1670 - 1100);
        assert_eq!(diff.file_entries[0].kind, DiffKind::Added);
    }
}
