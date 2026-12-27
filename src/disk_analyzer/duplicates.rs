use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use crate::disk_analyzer::model::ScanSnapshot;
use crate::disk_analyzer::safety::{classify_path_safety, PathSafety};

const CHUNK_4K: usize = 4096;
const SAMPLE_STEP_100M: u64 = 100 * 1024 * 1024;
const FULL_HASH_BUF: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct DuplicateFile {
    pub path: PathBuf,
    pub modified_unix: u32,
    pub safety: PathSafety,
}

#[derive(Debug, Clone)]
pub struct DuplicateGroup {
    #[allow(dead_code)]
    pub blake3_hex: String,
    pub file_size: u64,
    pub files: Vec<DuplicateFile>,
}

impl DuplicateGroup {
    pub fn wasted_bytes(&self) -> u64 {
        self.file_size
            .saturating_mul(self.files.len().saturating_sub(1) as u64)
    }
}

#[derive(Debug, Clone, Default)]
pub struct DuplicateProgress {
    pub stage: u8,
    pub stage_ru: &'static str,
    pub stage_en: &'static str,
    pub done: usize,
    pub total: usize,
}

#[derive(Debug, Clone)]
pub struct DuplicateReport {
    pub groups: Vec<DuplicateGroup>,
    pub total_duplicate_files: usize,
    pub wasted_bytes: u64,
    pub elapsed_ms: u64,
    #[allow(dead_code)]
    pub skipped_locked: usize,
}

#[derive(Debug, Clone, Default)]
pub struct DuplicateDeleteReport {
    pub recycled: usize,
    pub blocked: usize,
    pub failed: usize,
    pub freed_bytes: u64,
}

struct CandidateFile {
    path: PathBuf,
    size: u64,
    modified_unix: u32,
}

fn hash_slice_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Option<[u8; 32]> {
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return None,
        }
    }
    Some(*blake3::hash(&buf[..filled]).as_bytes())
}

fn hash_sampled_100mb(path: &PathBuf, size: u64) -> Option<[u8; 32]> {
    let mut file = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; CHUNK_4K];
    let mut off = SAMPLE_STEP_100M;
    while off < size {
        file.seek(SeekFrom::Start(off)).ok()?;
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        off = off.saturating_add(SAMPLE_STEP_100M);
    }
    Some(*hasher.finalize().as_bytes())
}

fn hash_full_blake3(path: &PathBuf, cancel: &AtomicBool) -> Option<[u8; 32]> {
    let mut file = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; FULL_HASH_BUF];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
            }
            Err(_) => return None,
        }
    }
    Some(*hasher.finalize().as_bytes())
}

fn refine_groups(
    groups: Vec<(u64, Vec<CandidateFile>)>,
    stage: u8,
    stage_ru: &'static str,
    stage_en: &'static str,
    cancel: &AtomicBool,
    skipped_locked: &mut usize,
    on_progress: &(dyn Fn(DuplicateProgress) + Send + Sync),
    mut hasher_fn: impl FnMut(&CandidateFile) -> Option<[u8; 32]>,
) -> Vec<(u64, Vec<CandidateFile>)> {
    let total: usize = groups.iter().map(|(_, v)| v.len()).sum();
    let mut done = 0usize;
    let mut out = Vec::new();
    on_progress(DuplicateProgress {
        stage,
        stage_ru,
        stage_en,
        done: 0,
        total,
    });

    for (size, items) in groups {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let mut buckets: HashMap<[u8; 32], Vec<CandidateFile>> = HashMap::new();
        for item in items {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if let Some(h) = hasher_fn(&item) {
                buckets.entry(h).or_default().push(item);
            } else {
                *skipped_locked += 1;
            }
            done += 1;
            if done % 32 == 0 || done == total {
                on_progress(DuplicateProgress {
                    stage,
                    stage_ru,
                    stage_en,
                    done,
                    total,
                });
            }
        }
        for (_, bucket) in buckets {
            if bucket.len() >= 2 {
                out.push((size, bucket));
            }
        }
    }
    out
}

/// 7-stage exact duplicate finder:
/// 1. Group by logical file size (`>= min_size`)
/// 2. Compare first 4 KB (`blake3`)
/// 3. Compare middle 4 KB (for files > 12 KB)
/// 4. Compare last 4 KB (for files > 8 KB)
/// 5. Sample 4 KB every 100 MiB (for files > 100 MiB)
/// 6. Full parallel chunked `BLAKE3` hash across up to 4 threads
/// 7. Verify live file existence, size, timestamp & safety classification
pub fn find_duplicates_7stage(
    snap: &ScanSnapshot,
    min_size: u64,
    cancel: &Arc<AtomicBool>,
    on_progress: &(dyn Fn(DuplicateProgress) + Send + Sync),
) -> DuplicateReport {
    let started = Instant::now();
    let mut skipped_locked = 0usize;

    // Stage 1: Group by file size (skip dirs, cloud stubs, hardlink dups, reparse links)
    on_progress(DuplicateProgress {
        stage: 1,
        stage_ru: "Группировка по размеру...",
        stage_en: "Grouping by size...",
        done: 0,
        total: snap.scanned_files as usize,
    });
    let mut by_size: HashMap<u64, Vec<CandidateFile>> = HashMap::new();
    if !snap.nodes.is_empty() {
        let root_name = snap.node_name(0);
        let root_str = if root_name.is_empty() {
            snap.root_path.clone()
        } else {
            root_name.to_string()
        };
        let mut stack: Vec<(u32, String)> = vec![(0, root_str)];
        while let Some((nid, cur_path)) = stack.pop() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let Some(node) = snap.nodes.get(nid as usize) else {
                continue;
            };
            if node.is_dir() {
                for &cid in snap.node_children(nid) {
                    let cname = snap.node_name(cid);
                    let mut p = String::with_capacity(cur_path.len() + cname.len() + 1);
                    p.push_str(&cur_path);
                    if !p.is_empty() && !p.ends_with('\\') && !p.ends_with('/') {
                        p.push('\\');
                    }
                    p.push_str(cname);
                    stack.push((cid, p));
                }
            } else if !node.is_cloud()
                && !node.is_hardlink_dup()
                && !node.is_reparse_link()
                && node.logical_size >= min_size
                && node.logical_size > 0
            {
                by_size.entry(node.logical_size).or_default().push(CandidateFile {
                    path: PathBuf::from(cur_path),
                    size: node.logical_size,
                    modified_unix: node.modified_unix,
                });
            }
        }
    }

    let mut groups: Vec<(u64, Vec<CandidateFile>)> = by_size
        .into_iter()
        .filter(|(_, v)| v.len() >= 2)
        .collect();

    // Stage 2: First 4 KB
    if !cancel.load(Ordering::Relaxed) && !groups.is_empty() {
        let mut buf = [0u8; CHUNK_4K];
        groups = refine_groups(
            groups,
            2,
            "Сравнение первых 4 КБ...",
            "Comparing first 4 KB...",
            cancel,
            &mut skipped_locked,
            on_progress,
            |cand| {
                let mut f = File::open(&cand.path).ok()?;
                hash_slice_at(&mut f, 0, &mut buf)
            },
        );
    }

    // Stage 3: Middle 4 KB (files > 12 KB)
    if !cancel.load(Ordering::Relaxed) && !groups.is_empty() {
        let mut buf = [0u8; CHUNK_4K];
        groups = refine_groups(
            groups,
            3,
            "Сравнение середины 4 КБ...",
            "Comparing middle 4 KB...",
            cancel,
            &mut skipped_locked,
            on_progress,
            |cand| {
                if cand.size <= (CHUNK_4K as u64) * 3 {
                    return Some([0u8; 32]);
                }
                let mut f = File::open(&cand.path).ok()?;
                hash_slice_at(&mut f, cand.size / 2, &mut buf)
            },
        );
    }

    // Stage 4: Last 4 KB (files > 8 KB)
    if !cancel.load(Ordering::Relaxed) && !groups.is_empty() {
        let mut buf = [0u8; CHUNK_4K];
        groups = refine_groups(
            groups,
            4,
            "Сравнение последних 4 КБ...",
            "Comparing last 4 KB...",
            cancel,
            &mut skipped_locked,
            on_progress,
            |cand| {
                if cand.size <= (CHUNK_4K as u64) * 2 {
                    return Some([0u8; 32]);
                }
                let mut f = File::open(&cand.path).ok()?;
                hash_slice_at(&mut f, cand.size.saturating_sub(CHUNK_4K as u64), &mut buf)
            },
        );
    }

    // Stage 5: 4 KB sample every 100 MiB (files > 100 MiB)
    if !cancel.load(Ordering::Relaxed) && !groups.is_empty() {
        groups = refine_groups(
            groups,
            5,
            "Выборка каждые 100 МБ...",
            "Sampling every 100 MB...",
            cancel,
            &mut skipped_locked,
            on_progress,
            |cand| {
                if cand.size <= SAMPLE_STEP_100M {
                    return Some([0u8; 32]);
                }
                hash_sampled_100mb(&cand.path, cand.size)
            },
        );
    }

    // Stage 6: Parallel full BLAKE3 hashing (up to 4 threads)
    let mut hashed_groups: Vec<(u64, [u8; 32], Vec<CandidateFile>)> = Vec::new();
    if !cancel.load(Ordering::Relaxed) && !groups.is_empty() {
        let flat_total: usize = groups.iter().map(|(_, v)| v.len()).sum();
        let flat: Vec<(usize, CandidateFile)> = groups
            .into_iter()
            .enumerate()
            .flat_map(|(gi, (_, items))| items.into_iter().map(move |c| (gi, c)))
            .collect();
        let total = flat.len();
        let next_idx = AtomicUsize::new(0);
        let done_ctr = AtomicUsize::new(0);
        let num_workers = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(1, 4)
            .min(total.max(1));

        on_progress(DuplicateProgress {
            stage: 6,
            stage_ru: "Полное хэширование BLAKE3...",
            stage_en: "Full BLAKE3 hashing...",
            done: 0,
            total: flat_total,
        });

        let mut results: Vec<Option<(usize, [u8; 32])>> = vec![None; total];
        let result_chunks: Vec<&mut [Option<(usize, [u8; 32])>]> = {
            // Collect per-worker vecs safely without unsafe aliasing
            let per_worker = std::sync::Mutex::new(Vec::<(usize, usize, Option<[u8; 32]>)>::with_capacity(total));
            thread::scope(|scope| {
                for _ in 0..num_workers {
                    let flat_ref = &flat;
                    let idx_ref = &next_idx;
                    let done_ref = &done_ctr;
                    let out_ref = &per_worker;
                    let cancel_ref = cancel.as_ref();
                    scope.spawn(move || loop {
                        if cancel_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        let i = idx_ref.fetch_add(1, Ordering::Relaxed);
                        if i >= flat_ref.len() {
                            break;
                        }
                        let (gi, ref cand) = flat_ref[i];
                        let h = hash_full_blake3(&cand.path, cancel_ref);
                        if let Ok(mut guard) = out_ref.lock() {
                            guard.push((i, gi, h));
                        }
                        let d = done_ref.fetch_add(1, Ordering::Relaxed) + 1;
                        if d % 8 == 0 || d == flat_total {
                            on_progress(DuplicateProgress {
                                stage: 6,
                                stage_ru: "Полное хэширование BLAKE3...",
                                stage_en: "Full BLAKE3 hashing...",
                                done: d,
                                total: flat_total,
                            });
                        }
                    });
                }
            });
            if let Ok(collected) = per_worker.into_inner() {
                for (i, gi, h_opt) in collected {
                    if let Some(h) = h_opt {
                        results[i] = Some((gi, h));
                    } else {
                        skipped_locked += 1;
                    }
                }
            }
            Vec::new()
        };
        let _ = result_chunks;

        let mut buckets: HashMap<(u64, [u8; 32]), Vec<CandidateFile>> = HashMap::new();
        for ((_, cand), res_opt) in flat.into_iter().zip(results.into_iter()) {
            if let Some((_, h)) = res_opt {
                buckets.entry((cand.size, h)).or_default().push(cand);
            }
        }
        for ((sz, h), items) in buckets {
            if items.len() >= 2 {
                hashed_groups.push((sz, h, items));
            }
        }
    }

    // Stage 7: Verify live existence, unchanged size, timestamp & safety classification
    on_progress(DuplicateProgress {
        stage: 7,
        stage_ru: "Проверка метаданных и таймстемпа...",
        stage_en: "Verifying timestamps and safety...",
        done: 0,
        total: hashed_groups.len(),
    });
    let mut final_groups = Vec::new();
    let mut total_duplicate_files = 0usize;
    let mut wasted_bytes = 0u64;

    for (gi, (sz, h, items)) in hashed_groups.into_iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let mut verified = Vec::with_capacity(items.len());
        for cand in items {
            let Ok(meta) = fs::metadata(&cand.path) else {
                continue;
            };
            if !meta.is_file() || meta.len() != sz {
                continue;
            }
            let live_mod = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
                .unwrap_or(cand.modified_unix);
            let safety = classify_path_safety(&cand.path.to_string_lossy());
            verified.push(DuplicateFile {
                path: cand.path,
                modified_unix: live_mod,
                safety,
            });
        }
        if verified.len() >= 2 {
            // Keep safest & oldest copy first so auto-select keeps the primary original!
            verified.sort_by(|a, b| {
                let sa = match a.safety {
                    PathSafety::Blocked { .. } => 0u8,
                    PathSafety::Caution { .. } => 1u8,
                    PathSafety::Safe => 2u8,
                };
                let sb = match b.safety {
                    PathSafety::Blocked { .. } => 0u8,
                    PathSafety::Caution { .. } => 1u8,
                    PathSafety::Safe => 2u8,
                };
                sa.cmp(&sb)
                    .then_with(|| a.modified_unix.cmp(&b.modified_unix))
                    .then_with(|| a.path.cmp(&b.path))
            });
            let hex = blake3::Hash::from_bytes(h).to_hex().to_string();
            let grp = DuplicateGroup {
                blake3_hex: hex,
                file_size: sz,
                files: verified,
            };
            total_duplicate_files += grp.files.len();
            wasted_bytes = wasted_bytes.saturating_add(grp.wasted_bytes());
            final_groups.push(grp);
        }
        on_progress(DuplicateProgress {
            stage: 7,
            stage_ru: "Проверка метаданных и таймстемпа...",
            stage_en: "Verifying timestamps and safety...",
            done: gi + 1,
            total: final_groups.len().max(gi + 1),
        });
    }

    final_groups.sort_unstable_by(|a, b| b.wasted_bytes().cmp(&a.wasted_bytes()));

    DuplicateReport {
        groups: final_groups,
        total_duplicate_files,
        wasted_bytes,
        elapsed_ms: started.elapsed().as_millis() as u64,
        skipped_locked,
    }
}

/// Safely moves selected duplicate files to the Windows Recycle Bin, skipping hard-blocked system paths.
pub fn recycle_duplicate_paths(paths: &[(PathBuf, u64)]) -> DuplicateDeleteReport {
    let mut rep = DuplicateDeleteReport::default();
    for (p, sz) in paths {
        if classify_path_safety(&p.to_string_lossy()).is_blocked() {
            rep.blocked += 1;
            continue;
        }
        if crate::uninstaller::runner::move_to_recycle_bin(p) {
            rep.recycled += 1;
            rep.freed_bytes = rep.freed_bytes.saturating_add(*sz);
        } else {
            rep.failed += 1;
        }
    }
    rep
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_analyzer::model::{node_flags, ExtRegistry, FileNode, ScanEngine, StringPool, NO_NODE};

    #[test]
    fn finds_exact_duplicates_7stage_and_skips_unique() {
        let dir = std::env::temp_dir().join(format!("trix_dup_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // 20 KB identical pair
        let mut a = vec![0x42u8; 20_480];
        a[10_240] = 0xAA;
        a[20_400] = 0x55;
        let p1 = dir.join("copy1.bin");
        let p2 = dir.join("copy2.bin");
        fs::write(&p1, &a).expect("w1");
        fs::write(&p2, &a).expect("w2");

        // Same 20 KB size, differs ONLY in middle byte -> must be rejected by Stage 3!
        let mut mid_diff = a.clone();
        mid_diff[10_240] = 0xBB;
        let p3 = dir.join("mid_diff.bin");
        fs::write(&p3, &mid_diff).expect("w3");

        // Same 20 KB size, differs ONLY in tail byte -> must be rejected by Stage 4!
        let mut tail_diff = a.clone();
        tail_diff[20_400] = 0x77;
        let p4 = dir.join("tail_diff.bin");
        fs::write(&p4, &tail_diff).expect("w4");

        let mut pool = StringPool::default();
        let (r0, rl0) = pool.push(&dir.to_string_lossy());
        let mut ext = ExtRegistry::default();
        let eid = ext.intern("a.bin");
        let mut nodes = vec![FileNode {
            parent: NO_NODE,
            name_off: r0,
            name_len: rl0,
            flags: node_flags::DIR,
            ..Default::default()
        }];
        for name in ["copy1.bin", "copy2.bin", "mid_diff.bin", "tail_diff.bin"] {
            let (off, len) = pool.push(name);
            ext.add_file(eid, 20_480, 20_480);
            nodes.push(FileNode {
                parent: 0,
                name_off: off,
                name_len: len,
                ext_id: eid,
                logical_size: 20_480,
                physical_size: 20_480,
                ..Default::default()
            });
        }
        let mut snap = ScanSnapshot {
            target_label: "test".into(),
            root_path: dir.to_string_lossy().into_owned(),
            scan_engine: ScanEngine::ParallelWalk,
            is_complete: true,
            is_cancelled: false,
            error: None,
            elapsed_ms: 1,
            scanned_files: 4,
            scanned_dirs: 0,
            skipped_errors: 0,
            cloud_placeholders: 0,
            hardlink_dups: 0,
            volume_total_bytes: 1_000_000,
            volume_free_bytes: 500_000,
            nodes,
            children: Vec::new(),
            strings: pool,
            ext_stats: ext.stats,
            ext_order_phys: Vec::new(),
            ext_order_log: Vec::new(),
        };
        snap.finalize_tree();

        let cancel = Arc::new(AtomicBool::new(false));
        let report = find_duplicates_7stage(&snap, 1024, &cancel, &|_| {});
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].files.len(), 2);
        assert_eq!(report.wasted_bytes, 20_480);
    }
}
