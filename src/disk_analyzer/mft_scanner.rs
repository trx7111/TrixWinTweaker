use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use ntfs_ng::index::{DirectoryBatch, IndexBuilder, PathPolicy, best_name};
use ntfs_ng::mft::Mft;
use ntfs_ng::record::{FileReference, Record};
use ntfs_ng::scan::{Chunk, Entry as ScanEntry, Projection, Scan};
use ntfs_ng::source::{Device, DeviceOptions, FileSource, ReadAt};
use ntfs_ng::time::unix_seconds_u32;
use ntfs_ng::value::{tags, FileName, StandardInformation};
use ntfs_ng::volume::Volume;
use ntfs_ng::{records, types};

use crate::config::{MapColorScheme, ScanPerfProfile};
use crate::disk_analyzer::model::{
    node_flags, ExtRegistry, FileNode, ScanEngine, ScanProfile, ScanSnapshot, StringPool, NO_NODE,
};
use crate::disk_analyzer::volumes::{choose_mft_tuning, detect_drive_media_type, DriveMediaType};
use crate::disk_analyzer::watcher::{capture_usn_baseline, UsnBaseline};

const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

const WOF_COMPRESSED_DATA_UTF16: &[u16] = &[
    b'W' as u16, b'o' as u16, b'f' as u16, b'C' as u16, b'o' as u16, b'm' as u16, b'p' as u16,
    b'r' as u16, b'e' as u16, b's' as u16, b's' as u16, b'e' as u16, b'd' as u16, b'D' as u16,
    b'a' as u16, b't' as u16, b'a' as u16,
];

/// Pure helper computing accurate `(logical_size, physical_size, extra_flags)` from NTFS metadata.
///
/// Key accuracy rules:
/// - In NTFS `$STANDARD_INFORMATION`, bit `0x0004_0000` is shared between `FILE_ATTRIBUTE_EA`
///   (present on tens of thousands of normal Windows files) and `FILE_ATTRIBUTE_RECALL_ON_OPEN`
///   (only meaningful on cloud/HSM reparse points). Never treat `0x0004_0000` alone as a cloud stub!
/// - Online-only cloud placeholders (`RECALL_ON_DATA_ACCESS`, or cloud/HSM reparse tag with
///   `RECALL_ON_OPEN`/`OFFLINE`/0 allocated, or `OFFLINE` with 0 allocated) => `(0, 0, CLOUD_PLACEHOLDER)`.
/// - Locally hydrated cloud files (cloud reparse tag with `allocated > 0`) keep their real sizes!
/// - WOF-compressed files store physical bytes in the named `WofCompressedData` stream.
/// - Resident files sit directly inside the 1 KB `$MFT` record (`physical_size = 0`, `RESIDENT`).
pub(crate) fn compute_ntfs_sizes(
    logical: u64,
    raw_allocated: u64,
    wof_allocated: Option<u64>,
    is_resident: bool,
    file_attrs: u32,
    reparse_tag: u32,
    base_flags: u16,
) -> (u64, u64, u16) {
    let mut flags = base_flags;
    let recall_data = (file_attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0;
    let recall_open = (file_attrs & FILE_ATTRIBUTE_RECALL_ON_OPEN) != 0;
    let offline = (file_attrs & FILE_ATTRIBUTE_OFFLINE) != 0;
    let cloud_tag = tags::is_cloud(reparse_tag)
        || reparse_tag == tags::ONEDRIVE
        || reparse_tag == tags::HSM;
    let no_local_alloc = raw_allocated == 0 && wof_allocated.unwrap_or(0) == 0;

    if recall_data
        || (cloud_tag && (recall_open || offline || no_local_alloc))
        || (offline && no_local_alloc)
    {
        flags |= node_flags::CLOUD_PLACEHOLDER;
        return (0, 0, flags);
    }

    if reparse_tag == tags::WOF {
        if let Some(wof_alloc) = wof_allocated {
            flags |= node_flags::COMPRESSED | node_flags::WOF_COMPRESSED;
            return (logical, wof_alloc, flags);
        }
    }

    if is_resident {
        flags |= node_flags::RESIDENT;
        return (logical, 0, flags);
    }

    (logical, raw_allocated, flags)
}

#[derive(Clone, Copy, Debug)]
struct MftFileInfo {
    record: u64,
    sequence: u16,
    logical: u64,
    raw_allocated: u64,
    wof_allocated: Option<u64>,
    file_attrs: u32,
    reparse_tag: u32,
    modified_unix: u32,
    flags: u16,
    is_resident: bool,
    is_dir: bool,
    has_data: bool,
    has_attr_list: bool,
    first_link: u32,
    link_count: u16,
}

#[derive(Clone, Copy, Debug)]
struct MftLink {
    parent: FileReference,
    name_off: u32,
    name_len: u16,
}

#[derive(Clone, Debug)]
struct MftExtPiece {
    base: FileReference,
    data: Option<(u64, u64, u16, bool)>,
    cont_allocated: u64,
    wof_allocated: Option<u64>,
    links: Vec<(FileReference, bool, u32, u16)>,
}

#[derive(Clone, Default)]
struct MftBatch {
    files: Vec<MftFileInfo>,
    links: Vec<MftLink>,
    names: String,
    pieces: Vec<MftExtPiece>,
    dir_meta: Vec<(u64, u32, u16, u16)>,
    directories: DirectoryBatch,
}

#[derive(Debug, Clone)]
pub struct MftScanOutput {
    pub snapshot: Arc<ScanSnapshot>,
    pub profile: ScanProfile,
    pub usn_baseline: Option<UsnBaseline>,
}

struct MftUsageProjection {
    cluster_size: u64,
}

impl MftUsageProjection {
    fn read_data_attr(
        &self,
        attr: &ntfs_ng::Attribute<'_>,
    ) -> Option<(u64, u64, u16, bool)> {
        if attr.is_resident() {
            let sz = attr.data_size().ok()?;
            return Some((sz, 0, node_flags::RESIDENT, true));
        }
        let extent = attr.non_resident().ok()?;
        let mut flags = 0u16;
        let is_comp = attr.is_compressed();
        let is_sparse = attr.is_sparse();
        if is_comp {
            flags |= node_flags::COMPRESSED;
        }
        if is_sparse {
            flags |= node_flags::SPARSE;
        }
        if !extent.is_first() {
            return None;
        }
        let allocated = if is_comp || is_sparse {
            if let Some(tot) = extent.total_allocated {
                tot
            } else {
                let mut sum_clusters = 0u64;
                for run in extent.runs() {
                    if let Ok(r) = run {
                        if r.lcn.is_some() {
                            sum_clusters = sum_clusters.saturating_add(r.length);
                        }
                    } else {
                        break;
                    }
                }
                sum_clusters.saturating_mul(self.cluster_size)
            }
        } else {
            extent.allocated_size
        };
        Some((extent.data_size, allocated, flags, false))
    }

    fn read_wof_alloc(&self, attr: &ntfs_ng::Attribute<'_>) -> Option<u64> {
        if attr.is_resident() {
            return attr.data_size().ok();
        }
        let extent = attr.non_resident().ok()?;
        if !extent.is_first() {
            return None;
        }
        if let Some(tot) = extent.total_allocated {
            Some(tot)
        } else if attr.is_compressed() || attr.is_sparse() {
            let mut sum_clusters = 0u64;
            for run in extent.runs() {
                if let Ok(r) = run {
                    if r.lcn.is_some() {
                        sum_clusters = sum_clusters.saturating_add(r.length);
                    }
                } else {
                    break;
                }
            }
            Some(sum_clusters.saturating_mul(self.cluster_size))
        } else {
            Some(extent.allocated_size)
        }
    }
}

impl Projection for MftUsageProjection {
    type Output = MftBatch;
    type Scratch = (MftBatch, Vec<(FileReference, bool, u32, u16)>);

    fn scratch(&self) -> Self::Scratch {
        (MftBatch::default(), Vec::with_capacity(4))
    }

    fn begin(&self, (batch, _): &mut Self::Scratch, chunk: Chunk) -> Self::Output {
        batch.files.clear();
        batch.files.reserve(chunk.records / 2);
        batch.links.clear();
        batch.links.reserve(chunk.records / 2);
        batch.names.clear();
        batch.names.reserve(chunk.records * 14);
        batch.pieces.clear();
        batch.dir_meta.clear();
        batch.directories = DirectoryBatch::new();
        MftBatch::default()
    }

    fn end(&self, output: &mut Self::Output, (batch, _): &mut Self::Scratch) {
        output.files.extend_from_slice(&batch.files);
        output.links.extend_from_slice(&batch.links);
        output.names.push_str(&batch.names);
        output.pieces = std::mem::take(&mut batch.pieces);
        output.dir_meta.extend_from_slice(&batch.dir_meta);
        output.directories = std::mem::take(&mut batch.directories);
    }

    fn entry(
        &self,
        _: &mut Self::Output,
        (batch, tmp_names): &mut Self::Scratch,
        number: u64,
        entry: ScanEntry<'_>,
    ) {
        let ScanEntry::Record(record) = entry else {
            return;
        };
        let header = record.header();
        if !header.in_use() {
            return;
        }
        if !header.is_base() {
            self.handle_extension(batch, &record);
            return;
        }
        if number == records::ROOT || (header.is_directory() && number >= records::FIRST_USER) {
            batch.directories.add(number, header, best_name(&record));
            let mut dir_mod = 0u32;
            let mut dir_win_attrs = 0u16;
            let mut dir_extra_flags = 0u16;
            for attr in record.attributes() {
                let Ok(attr) = attr else { break };
                match attr.type_code() {
                    types::STANDARD_INFORMATION => {
                        if let Ok(val) = attr.value() {
                            if let Some(times) = StandardInformation::times_of(val) {
                                dir_mod = unix_seconds_u32(times.modified);
                            }
                            if let Some(slice) = val.get(0x20..0x24) {
                                dir_win_attrs = (u32::from_le_bytes([
                                    slice[0], slice[1], slice[2], slice[3],
                                ]) & 0xFFFF) as u16;
                            }
                        }
                    }
                    types::REPARSE_POINT => {
                        if let Ok(val) = attr.value() {
                            if let Some(t) = val.get(0..4) {
                                let tag = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
                                if tag == tags::SYMLINK || tag == tags::MOUNT_POINT {
                                    dir_extra_flags |= node_flags::REPARSE_LINK;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            batch
                .dir_meta
                .push((number, dir_mod, dir_win_attrs, dir_extra_flags));
        }
        if number < records::FIRST_USER || header.is_directory() {
            return;
        }

        let mut logical = 0u64;
        let mut raw_allocated = 0u64;
        let mut wof_allocated: Option<u64> = None;
        let mut file_attrs = 0u32;
        let mut reparse_tag = 0u32;
        let mut modified_unix = 0u32;
        let mut flags = 0u16;
        let mut is_resident = false;
        let mut has_data = false;
        let mut has_attr_list = false;
        let mut fallback_name_size = 0u64;
        tmp_names.clear();

        for attr in record.attributes() {
            let Ok(attr) = attr else { break };
            match attr.type_code() {
                types::STANDARD_INFORMATION => {
                    if let Ok(val) = attr.value() {
                        if let Some(times) = StandardInformation::times_of(val) {
                            modified_unix = unix_seconds_u32(times.modified);
                        }
                        if let Some(slice) = val.get(0x20..0x24) {
                            file_attrs =
                                u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                        }
                    }
                }
                types::FILE_NAME => {
                    if let Ok(val) = attr.value() {
                        if let Ok(fn_val) = FileName::parse(val) {
                            if fallback_name_size == 0 {
                                fallback_name_size = fn_val.data_size;
                            }
                            let start = batch.names.len();
                            fn_val.name.push_lossy(&mut batch.names);
                            let len = (batch.names.len() - start).min(u16::MAX as usize) as u16;
                            tmp_names.push((
                                fn_val.parent,
                                fn_val.namespace.is_dos_only(),
                                start as u32,
                                len,
                            ));
                        }
                    }
                }
                types::DATA => {
                    if attr.is_unnamed() {
                        if let Some((sz, alloc, df, res)) = self.read_data_attr(&attr) {
                            logical = sz;
                            raw_allocated = alloc;
                            flags |= df;
                            is_resident = res;
                            has_data = true;
                        }
                    } else if attr
                        .name()
                        .is_ok_and(|n| n.eq_units(WOF_COMPRESSED_DATA_UTF16))
                    {
                        if let Some(alloc) = self.read_wof_alloc(&attr) {
                            wof_allocated = Some(alloc);
                        }
                    }
                }
                types::REPARSE_POINT => {
                    if let Ok(val) = attr.value() {
                        if let Some(t) = val.get(0..4) {
                            reparse_tag = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
                            if reparse_tag == tags::SYMLINK || reparse_tag == tags::MOUNT_POINT {
                                flags |= node_flags::REPARSE_LINK;
                            }
                        }
                    }
                }
                types::ATTRIBUTE_LIST => {
                    has_attr_list = true;
                }
                _ => {}
            }
        }

        if !has_data && fallback_name_size > 0 {
            logical = fallback_name_size;
        }

        let first_link = batch.links.len() as u32;
        for &(parent, dos_only, name_off, name_len) in tmp_names.iter() {
            if dos_only
                && tmp_names
                    .iter()
                    .any(|&(p, d, _, _)| p == parent && !d)
            {
                continue;
            }
            batch.links.push(MftLink {
                parent,
                name_off,
                name_len,
            });
        }
        let link_count = (batch.links.len() as u32 - first_link).min(u16::MAX as u32) as u16;
        if link_count == 0 && !has_attr_list {
            return;
        }

        batch.files.push(MftFileInfo {
            record: number,
            sequence: header.sequence,
            logical,
            raw_allocated,
            wof_allocated,
            file_attrs,
            reparse_tag,
            modified_unix,
            flags,
            is_resident,
            is_dir: false,
            has_data,
            has_attr_list,
            first_link,
            link_count,
        });
    }
}

impl MftUsageProjection {
    fn handle_extension(&self, batch: &mut MftBatch, record: &Record<'_>) {
        let header = record.header();
        let mut piece = MftExtPiece {
            base: header.base_record,
            data: None,
            cont_allocated: 0,
            wof_allocated: None,
            links: Vec::new(),
        };
        for attr in record.attributes() {
            let Ok(attr) = attr else { break };
            match attr.type_code() {
                types::DATA => {
                    if attr.is_unnamed() {
                        if let Some(d) = self.read_data_attr(&attr) {
                            piece.data = Some(d);
                        } else if !attr.is_resident() && (attr.is_compressed() || attr.is_sparse())
                        {
                            if let Ok(ext) = attr.non_resident() {
                                let mut sum_clusters = 0u64;
                                for run in ext.runs() {
                                    if let Ok(r) = run {
                                        if r.lcn.is_some() {
                                            sum_clusters = sum_clusters.saturating_add(r.length);
                                        }
                                    } else {
                                        break;
                                    }
                                }
                                piece.cont_allocated = piece
                                    .cont_allocated
                                    .saturating_add(sum_clusters.saturating_mul(self.cluster_size));
                            }
                        }
                    } else if attr
                        .name()
                        .is_ok_and(|n| n.eq_units(WOF_COMPRESSED_DATA_UTF16))
                    {
                        if let Some(alloc) = self.read_wof_alloc(&attr) {
                            piece.wof_allocated = Some(alloc);
                        }
                    }
                }
                types::FILE_NAME => {
                    if let Ok(val) = attr.value() {
                        if let Ok((parent, ns, name)) = FileName::link(val) {
                            batch.directories.add_extension_name(
                                header.base_record,
                                parent,
                                ns,
                                name,
                            );
                            let start = batch.names.len();
                            name.push_lossy(&mut batch.names);
                            let len = (batch.names.len() - start).min(u16::MAX as usize) as u16;
                            piece.links.push((
                                parent,
                                ns.is_dos_only(),
                                start as u32,
                                len,
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
        if piece.data.is_some()
            || piece.cont_allocated > 0
            || piece.wof_allocated.is_some()
            || !piece.links.is_empty()
        {
            batch.pieces.push(piece);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn assemble_snapshot_from_batches(
    batches: &[MftBatch],
    dir_batches: Vec<DirectoryBatch>,
    records: u64,
    target_label: &str,
    root_path: &str,
    vol_total: u64,
    vol_free: u64,
    elapsed_ms: u64,
    is_complete: bool,
    is_cancelled: bool,
) -> ScanSnapshot {
    let mut idx_builder = IndexBuilder::new();
    for db in dir_batches {
        idx_builder.push(db);
    }
    let dir_index = idx_builder.build(records, PathPolicy::LIVE);

    // Map MFT record number -> (batch_idx, file_idx) only for files needing extension folding
    let mut attr_list_map: HashMap<u64, (usize, usize)> = HashMap::new();
    let mut total_files_est = 0usize;
    for (bi, b) in batches.iter().enumerate() {
        total_files_est += b.files.len();
        for (fi, f) in b.files.iter().enumerate() {
            if f.has_attr_list {
                attr_list_map.insert(f.record, (bi, fi));
            }
        }
    }

    // Fold extension records into local override maps without mutating caller's slice
    let mut ext_overrides: HashMap<u64, (Option<(u64, u64, u16, bool)>, Option<u64>, u64)> =
        HashMap::new();
    let mut extra_links: Vec<(u64, FileReference, bool, String)> = Vec::new();
    for b in batches {
        for piece in &b.pieces {
            let Some(&(bi, fi)) = attr_list_map.get(&piece.base.record) else {
                continue;
            };
            let base_file = &batches[bi].files[fi];
            if base_file.sequence != piece.base.sequence {
                continue;
            }
            if piece.data.is_some() || piece.cont_allocated > 0 || piece.wof_allocated.is_some() {
                let entry = ext_overrides
                    .entry(piece.base.record)
                    .or_insert((None, None, 0));
                if piece.data.is_some() && entry.0.is_none() {
                    entry.0 = piece.data;
                }
                if piece.wof_allocated.is_some() && entry.1.is_none() {
                    entry.1 = piece.wof_allocated;
                }
                entry.2 = entry.2.saturating_add(piece.cont_allocated);
            }
            for &(parent, dos_only, off, len) in &piece.links {
                if !dos_only {
                    let s = b
                        .names
                        .get(off as usize..(off as usize).saturating_add(len as usize))
                        .unwrap_or("")
                        .to_string();
                    if !s.is_empty() {
                        extra_links.push((piece.base.record, parent, dos_only, s));
                    }
                }
            }
        }
    }

    let mut dir_meta_map: HashMap<u64, (u32, u16, u16)> = HashMap::new();
    for b in batches {
        for &(rec, mod_u, wa, ef) in &b.dir_meta {
            dir_meta_map.insert(rec, (mod_u, wa, ef));
        }
    }
    let (root_mod, root_attrs, root_extra) = dir_meta_map
        .get(&records::ROOT)
        .copied()
        .unwrap_or((0, 0, 0));

    let mut strings = StringPool::with_capacity(total_files_est.saturating_mul(16).max(64 * 1024));
    let mut ext_reg = ExtRegistry::default();
    let mut nodes: Vec<FileNode> = Vec::with_capacity(dir_index.len() + total_files_est + 1);

    let root_label = root_path.trim_end_matches('\\');
    let root_display = if root_label.is_empty() {
        root_path
    } else {
        root_label
    };
    let (roff, rlen) = strings.push(root_display);
    nodes.push(FileNode {
        parent: NO_NODE,
        name_off: roff,
        name_len: rlen,
        flags: node_flags::DIR | root_extra,
        win_attrs: root_attrs,
        modified_unix: root_mod,
        file_index: records::ROOT,
        ..Default::default()
    });

    // Materialize reachable directories in topological order from root (record 5)
    let mut dir_to_node: Vec<u32> = vec![NO_NODE; dir_index.len()];
    if let Some(root_dir_id) = dir_index.directory(records::ROOT) {
        dir_to_node[root_dir_id as usize] = 0;
    }

    let mut scanned_dirs = 0u64;
    // Two-pass ensures parent indices resolve smoothly regardless of dir_id ordering
    for did in 0..dir_index.len() as u32 {
        if dir_to_node[did as usize] != NO_NODE {
            continue;
        }
        if !dir_index
            .state(did)
            .is_some_and(ntfs_ng::index::DirectoryState::is_reachable)
        {
            continue;
        }
        let dname = dir_index.name_str(did);
        if dname.is_empty() {
            continue;
        }
        let nid = nodes.len() as u32;
        if nid >= u32::MAX - 16 {
            break;
        }
        let (off, len) = strings.push(dname);
        let rec = dir_index.reference(did).map_or(0, |r| r.record);
        let (d_mod, d_attrs, d_extra) = dir_meta_map.get(&rec).copied().unwrap_or((0, 0, 0));
        nodes.push(FileNode {
            parent: 0, // fixed in second pass below
            name_off: off,
            name_len: len,
            flags: node_flags::DIR | d_extra,
            win_attrs: d_attrs,
            modified_unix: d_mod,
            file_index: rec,
            ..Default::default()
        });
        dir_to_node[did as usize] = nid;
        scanned_dirs += 1;
    }
    for did in 0..dir_index.len() as u32 {
        let nid = dir_to_node[did as usize];
        if nid == NO_NODE || nid == 0 {
            continue;
        }
        let parent_nid = dir_index
            .parent(did)
            .and_then(|pd| dir_to_node.get(pd as usize).copied())
            .filter(|&pn| pn != NO_NODE)
            .unwrap_or(0);
        nodes[nid as usize].parent = parent_nid;
    }

    let mut seen_records: HashSet<u64> = HashSet::with_capacity(total_files_est);
    let mut scanned_files = 0u64;
    let mut cloud_placeholders = 0u64;
    let mut hardlink_dups = 0u64;

    for b in batches {
        for f in &b.files {
            if f.is_dir {
                continue;
            }
            let (mut logical, mut raw_alloc, mut base_flags, mut is_res) =
                (f.logical, f.raw_allocated, f.flags, f.is_resident);
            let mut wof_alloc = f.wof_allocated;
            if let Some(&(ext_data, ext_wof, cont_alloc)) = ext_overrides.get(&f.record) {
                if let Some((sz, al, df, res)) = ext_data {
                    if !f.has_data || raw_alloc == 0 {
                        logical = sz;
                        raw_alloc = al;
                        base_flags |= df;
                        is_res = res;
                    }
                }
                if cont_alloc > 0 && (base_flags & (node_flags::COMPRESSED | node_flags::SPARSE)) != 0
                {
                    raw_alloc = raw_alloc.saturating_add(cont_alloc);
                }
                if wof_alloc.is_none() {
                    wof_alloc = ext_wof;
                }
            }

            let (eff_log, eff_phys, eff_flags) = compute_ntfs_sizes(
                logical,
                raw_alloc,
                wof_alloc,
                is_res,
                f.file_attrs,
                f.reparse_tag,
                base_flags,
            );

            let start = f.first_link as usize;
            let end = start.saturating_add(f.link_count as usize);
            for link in b.links.get(start..end).unwrap_or(&[]) {
                let Some(parent_did) = dir_index.locate(link.parent) else {
                    continue;
                };
                let parent_nid = dir_to_node
                    .get(parent_did as usize)
                    .copied()
                    .unwrap_or(NO_NODE);
                if parent_nid == NO_NODE {
                    continue;
                }
                if nodes.len() >= (u32::MAX as usize) - 16 {
                    break;
                }
                let fname = b
                    .names
                    .get(link.name_off as usize..(link.name_off as usize).saturating_add(link.name_len as usize))
                    .unwrap_or("");
                if fname.is_empty() {
                    continue;
                }
                let is_dup = !seen_records.insert(f.record);
                let (node_phys, node_fl) = if is_dup {
                    hardlink_dups += 1;
                    (0, eff_flags | node_flags::HARDLINK_DUP)
                } else {
                    (eff_phys, eff_flags)
                };
                if !is_dup && (eff_flags & node_flags::CLOUD_PLACEHOLDER) != 0 {
                    cloud_placeholders += 1;
                }
                let (off, len) = strings.push(fname);
                let ext_id = ext_reg.intern(fname);
                if !is_dup {
                    ext_reg.add_file(ext_id, node_phys, eff_log);
                }
                nodes.push(FileNode {
                    parent: parent_nid,
                    name_off: off,
                    name_len: len,
                    ext_id,
                    flags: node_fl,
                    win_attrs: (f.file_attrs & 0xFFFF) as u16,
                    logical_size: eff_log,
                    physical_size: node_phys,
                    modified_unix: f.modified_unix,
                    file_index: f.record,
                    ..Default::default()
                });
                scanned_files += 1;
            }
        }
    }

    // Add names stored in extension records for files with long link lists
    for (rec, parent_ref, _dos, fname) in extra_links {
        let Some(&(bi, fi)) = attr_list_map.get(&rec) else {
            continue;
        };
        let Some(parent_did) = dir_index.locate(parent_ref) else {
            continue;
        };
        let parent_nid = dir_to_node
            .get(parent_did as usize)
            .copied()
            .unwrap_or(NO_NODE);
        if parent_nid == NO_NODE || nodes.len() >= (u32::MAX as usize) - 16 {
            continue;
        }
        let f = &batches[bi].files[fi];
        let (mut logical, mut raw_alloc, mut base_flags, mut is_res) =
            (f.logical, f.raw_allocated, f.flags, f.is_resident);
        let mut wof_alloc = f.wof_allocated;
        if let Some(&(ext_data, ext_wof, cont_alloc)) = ext_overrides.get(&rec) {
            if let Some((sz, al, df, res)) = ext_data {
                if !f.has_data || raw_alloc == 0 {
                    logical = sz;
                    raw_alloc = al;
                    base_flags |= df;
                    is_res = res;
                }
            }
            if cont_alloc > 0 && (base_flags & (node_flags::COMPRESSED | node_flags::SPARSE)) != 0 {
                raw_alloc = raw_alloc.saturating_add(cont_alloc);
            }
            if wof_alloc.is_none() {
                wof_alloc = ext_wof;
            }
        }
        let (eff_log, eff_phys, eff_flags) = compute_ntfs_sizes(
            logical,
            raw_alloc,
            wof_alloc,
            is_res,
            f.file_attrs,
            f.reparse_tag,
            base_flags,
        );
        let is_dup = !seen_records.insert(rec);
        let (node_phys, node_fl) = if is_dup {
            hardlink_dups += 1;
            (0, eff_flags | node_flags::HARDLINK_DUP)
        } else {
            (eff_phys, eff_flags)
        };
        if !is_dup && (eff_flags & node_flags::CLOUD_PLACEHOLDER) != 0 {
            cloud_placeholders += 1;
        }
        let (off, len) = strings.push(&fname);
        let ext_id = ext_reg.intern(&fname);
        if !is_dup {
            ext_reg.add_file(ext_id, node_phys, eff_log);
        }
        nodes.push(FileNode {
            parent: parent_nid,
            name_off: off,
            name_len: len,
            ext_id,
            flags: node_fl,
            win_attrs: (f.file_attrs & 0xFFFF) as u16,
            logical_size: eff_log,
            physical_size: node_phys,
            modified_unix: f.modified_unix,
            file_index: rec,
            ..Default::default()
        });
        scanned_files += 1;
    }

    let mut snap = ScanSnapshot {
        target_label: target_label.to_string(),
        root_path: root_path.to_string(),
        scan_engine: ScanEngine::NtfsMft,
        is_complete,
        is_cancelled,
        error: None,
        elapsed_ms,
        scanned_files,
        scanned_dirs,
        skipped_errors: 0,
        cloud_placeholders,
        hardlink_dups,
        volume_total_bytes: vol_total,
        volume_free_bytes: vol_free,
        nodes,
        children: Vec::new(),
        strings,
        ext_stats: ext_reg.stats,
        ext_order_phys: Vec::new(),
        ext_order_log: Vec::new(),
    };
    snap.finalize_tree();
    snap
}

/// Reads `$MFT`'s `$BITMAP` attribute (record 0) safely up to 16 MiB so `Scan::in_use`
/// can skip completely unused chunks without issuing disk reads.
fn try_read_mft_bitmap<S: ReadAt>(volume: &Volume<S>) -> Option<Vec<u8>> {
    const MAX_BITMAP_BYTES: u64 = 16 * 1024 * 1024;
    let mut rec_buf = Vec::new();
    let rec = volume.record(records::MFT, &mut rec_buf).ok()?;
    let list = volume.attribute_list(&rec).ok().flatten();
    let (map, sizes) = volume
        .runs(records::MFT, &rec, list.as_deref(), types::BITMAP, &[])
        .ok()??;
    if sizes.data == 0 || sizes.data > MAX_BITMAP_BYTES {
        return None;
    }
    let mft_records = volume.mft().records();
    if sizes.data.saturating_mul(8) < mft_records {
        return None;
    }
    let mut bitmap = vec![0u8; sizes.data as usize];
    for (off, len, place) in map.pieces(0..sizes.data) {
        let start = off as usize;
        let end = start.saturating_add(len as usize);
        let slot = bitmap.get_mut(start..end)?;
        match place {
            ntfs_ng::mft::Place::Volume(pos) => {
                ntfs_ng::source::read_at(volume.mft().source(), pos, slot).ok()?;
            }
            ntfs_ng::mft::Place::Sparse => slot.fill(0),
            ntfs_ng::mft::Place::Unmapped => return None,
        }
    }
    // Sanity check: record 0 ($MFT itself) must be marked in use.
    if bitmap.first().is_none_or(|b| (b & 1) == 0) {
        return None;
    }
    Some(bitmap)
}

#[allow(clippy::too_many_arguments)]
fn scan_mft_generic<S: ReadAt>(
    mft: &Mft<S>,
    cluster_size: u64,
    mft_bitmap: Option<&[u8]>,
    media_type: DriveMediaType,
    perf_profile: ScanPerfProfile,
    color_scheme: MapColorScheme,
    target_label: String,
    root_path: String,
    vol_total: u64,
    vol_free: u64,
    live_slot: &Arc<ArcSwapOption<ScanSnapshot>>,
    cancel: &Arc<AtomicBool>,
    progress_counter: &Arc<AtomicU64>,
    on_tick: &(dyn Fn() + Send + Sync),
) -> Result<(Arc<ScanSnapshot>, ScanProfile), String> {
    let started = Instant::now();
    progress_counter.store(0, Ordering::Relaxed);
    let total_records = mft.records();
    let proj = MftUsageProjection { cluster_size };

    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let (threads_used, chunk_bytes) = choose_mft_tuning(media_type, perf_profile, cpus);

    let mut batches: Vec<MftBatch> = Vec::new();
    let mut dir_batches: Vec<DirectoryBatch> = Vec::new();
    let mut last_tick = Instant::now();
    let mut last_preview = Instant::now();
    let mut last_preview_ms: u64 = 0;
    let mut last_preview_records: u64 = 0;

    let mut scanner = Scan::new(mft)
        .ordered(false)
        .threads(threads_used)
        .chunk_bytes(chunk_bytes)
        .cancel(cancel)
        .progress(progress_counter);
    if let Some(bm) = mft_bitmap {
        scanner = scanner.in_use(bm);
    }

    let read_started = Instant::now();
    let scan_res = scanner.run(&proj, |_chunk, mut batch| {
        if !batch.directories.is_empty() {
            dir_batches.push(std::mem::take(&mut batch.directories));
        }
        if !batch.files.is_empty() || !batch.pieces.is_empty() || !batch.dir_meta.is_empty() {
            batches.push(batch);
        }
        if last_tick.elapsed() >= Duration::from_millis(90) {
            last_tick = Instant::now();
            on_tick();
        }
        // Adaptive live-preview throttling avoids O(N^2) rebuilding during large MFT scans.
        let done_recs = progress_counter.load(Ordering::Relaxed);
        let min_gap = Duration::from_millis(450).max(Duration::from_millis(last_preview_ms.saturating_mul(4)));
        if total_records <= 250_000
            && done_recs.saturating_sub(last_preview_records) >= 25_000
            && last_preview.elapsed() >= min_gap
        {
            let p_start = Instant::now();
            let mut preview = assemble_snapshot_from_batches(
                &batches,
                dir_batches.clone(),
                total_records,
                &target_label,
                &root_path,
                vol_total,
                vol_free,
                started.elapsed().as_millis() as u64,
                false,
                false,
            );
            preview.apply_ranked_colors(color_scheme);
            live_slot.store(Some(Arc::new(preview)));
            last_preview_ms = p_start.elapsed().as_millis() as u64;
            last_preview_records = done_recs;
            last_preview = Instant::now();
            on_tick();
        }
        ControlFlow::Continue(())
    });
    let read_and_parse_ms = read_started.elapsed().as_millis() as u64;

    let cancelled = cancel.load(Ordering::Relaxed) || scan_res.is_err();
    let bytes_read = match &scan_res {
        Ok(sum) => sum.bytes_read,
        Err(_) => 0,
    };
    if let Err(err) = scan_res {
        if !cancel.load(Ordering::Relaxed) {
            return Err(format!("Ошибка чтения $MFT: {err}"));
        }
    }

    let assemble_started = Instant::now();
    let mut final_snap = assemble_snapshot_from_batches(
        &batches,
        dir_batches,
        total_records,
        &target_label,
        &root_path,
        vol_total,
        vol_free,
        started.elapsed().as_millis() as u64,
        !cancelled,
        cancelled,
    );
    let assemble_tree_ms = assemble_started.elapsed().as_millis() as u64;

    let finalize_started = Instant::now();
    final_snap.apply_ranked_colors(color_scheme);
    let finalize_ms = finalize_started.elapsed().as_millis() as u64;
    let total_ms = started.elapsed().as_millis() as u64;
    final_snap.elapsed_ms = total_ms;
    let estimated_ram_bytes = final_snap.estimated_ram_bytes();

    // Share one Arc between `live_slot` and caller — zero peak-RAM duplicate clone!
    let arc = Arc::new(final_snap);
    live_slot.store(Some(arc.clone()));
    on_tick();

    let profile = ScanProfile {
        read_and_parse_ms,
        assemble_tree_ms,
        finalize_ms,
        total_ms,
        records_total: total_records,
        bytes_read,
        bitmap_used: mft_bitmap.is_some(),
        estimated_ram_bytes,
        threads_used,
        chunk_bytes,
        media_type,
    };
    Ok((arc, profile))
}

#[allow(clippy::too_many_arguments)]
pub fn scan_ntfs_volume(
    letter: char,
    target_label: String,
    vol_total: u64,
    vol_free: u64,
    perf_profile: ScanPerfProfile,
    color_scheme: MapColorScheme,
    live_slot: &Arc<ArcSwapOption<ScanSnapshot>>,
    cancel: &Arc<AtomicBool>,
    progress_counter: &Arc<AtomicU64>,
    on_tick: &(dyn Fn() + Send + Sync),
) -> Result<MftScanOutput, String> {
    let dev_path = format!(r"\\.\{letter}:");
    let root_path = format!("{letter}:\\");
    let media_type = detect_drive_media_type(Path::new(&root_path));

    // Capture USN cursor strictly BEFORE reading `$MFT` so mid-scan changes are never missed.
    let usn_baseline = capture_usn_baseline(letter);

    // Prefer unbuffered raw reads (faster, avoids evicting OS file cache), with buffered fallback.
    let device = Device::open(
        &dev_path,
        DeviceOptions {
            unbuffered: true,
            alignment: 4096,
            len: None,
        },
    )
    .or_else(|_| {
        Device::open(
            &dev_path,
            DeviceOptions {
                unbuffered: false,
                alignment: 4096,
                len: None,
            },
        )
    })
    .map_err(|e| format!("Не удалось открыть том {dev_path}: {e}"))?;

    let volume = Volume::open(device)
        .map_err(|e| format!("Том {letter}: не похож на доступный NTFS: {e}"))?;
    let cluster_size = volume.cluster_size().max(512);
    let mft_bitmap = try_read_mft_bitmap(&volume);
    let (snapshot, profile) = scan_mft_generic(
        volume.mft(),
        cluster_size,
        mft_bitmap.as_deref(),
        media_type,
        perf_profile,
        color_scheme,
        target_label,
        root_path,
        vol_total,
        vol_free,
        live_slot,
        cancel,
        progress_counter,
        on_tick,
    )?;
    Ok(MftScanOutput {
        snapshot,
        profile,
        usn_baseline,
    })
}

pub fn scan_mft_file(
    path: &Path,
    perf_profile: ScanPerfProfile,
    color_scheme: MapColorScheme,
    live_slot: &Arc<ArcSwapOption<ScanSnapshot>>,
    cancel: &Arc<AtomicBool>,
    progress_counter: &Arc<AtomicU64>,
    on_tick: &(dyn Fn() + Send + Sync),
) -> Result<MftScanOutput, String> {
    let media_type = detect_drive_media_type(path);
    let src = FileSource::open(path).map_err(|e| format!("Не удалось открыть $MFT: {e}"))?;
    let mft = Mft::from_file(src).map_err(|e| format!("Некорректный файл $MFT: {e}"))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "$MFT".to_string());
    let (snapshot, profile) = scan_mft_generic(
        &mft,
        4096,
        None,
        media_type,
        perf_profile,
        color_scheme,
        format!("MFT: {name}"),
        path.to_string_lossy().into_owned(),
        0,
        0,
        live_slot,
        cancel,
        progress_counter,
        on_tick,
    )?;
    Ok(MftScanOutput {
        snapshot,
        profile,
        usn_baseline: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_accurate_ntfs_sizes_for_cloud_wof_resident_and_sparse() {
        // Online-only OneDrive cloud placeholder => 0 bytes
        let (log, phys, fl) = compute_ntfs_sizes(
            10_000_000,
            0,
            None,
            false,
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            tags::CLOUD,
            0,
        );
        assert_eq!((log, phys), (0, 0));
        assert_ne!(fl & node_flags::CLOUD_PLACEHOLDER, 0);

        // Hydrated OneDrive file (cloud tag BUT allocated > 0 and no offline flags) keeps real sizes!
        let (log2, phys2, fl2) = compute_ntfs_sizes(
            5000,
            8192,
            None,
            false,
            0x20,
            tags::CLOUD,
            0,
        );
        assert_eq!((log2, phys2), (5000, 8192));
        assert_eq!(fl2 & node_flags::CLOUD_PLACEHOLDER, 0);

        // WOF compressed file uses WofCompressedData allocation
        let (log3, phys3, fl3) = compute_ntfs_sizes(
            1_000_000,
            0,
            Some(320_000),
            false,
            0,
            tags::WOF,
            0,
        );
        assert_eq!((log3, phys3), (1_000_000, 320_000));
        assert_ne!(fl3 & node_flags::WOF_COMPRESSED, 0);

        // Resident file lives inside $MFT record => 0 extra clusters on disk
        let (log4, phys4, fl4) = compute_ntfs_sizes(180, 0, None, true, 0, 0, 0);
        assert_eq!((log4, phys4), (180, 0));
        assert_ne!(fl4 & node_flags::RESIDENT, 0);

        // Sparse / LZNT1 compressed preserves allocated bytes from data runs
        let (log5, phys5, fl5) = compute_ntfs_sizes(
            100_000_000,
            4096,
            None,
            false,
            0,
            0,
            node_flags::SPARSE,
        );
        assert_eq!((log5, phys5), (100_000_000, 4096));
        assert_ne!(fl5 & node_flags::SPARSE, 0);

        // Regression test: normal file with FILE_ATTRIBUTE_EA (0x0004_0000) and NO cloud tag
        // MUST keep its real logical & physical sizes!
        let (log6, phys6, fl6) = compute_ntfs_sizes(
            12_345,
            16_384,
            None,
            false,
            FILE_ATTRIBUTE_RECALL_ON_OPEN, // 0x0004_0000 == FILE_ATTRIBUTE_EA on NTFS!
            0,
            0,
        );
        assert_eq!((log6, phys6), (12_345, 16_384));
        assert_eq!(fl6 & node_flags::CLOUD_PLACEHOLDER, 0);

        // Cloud reparse file WITH RECALL_ON_OPEN (0x0004_0000) IS an online-only placeholder => 0 bytes
        let (log7, phys7, fl7) = compute_ntfs_sizes(
            99_999,
            0,
            None,
            false,
            FILE_ATTRIBUTE_RECALL_ON_OPEN,
            tags::CLOUD,
            0,
        );
        assert_eq!((log7, phys7), (0, 0));
        assert_ne!(fl7 & node_flags::CLOUD_PLACEHOLDER, 0);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn profiles_live_ntfs_mft_if_elevated() {
        if !crate::tweaks::cleanup::is_running_as_admin() {
            eprintln!("Skipping live MFT profiling test (not running as admin).");
            return;
        }
        let slot = Arc::new(ArcSwapOption::empty());
        let cancel = Arc::new(AtomicBool::new(false));
        let prog = Arc::new(AtomicU64::new(0));
        let (tot, free) = crate::disk_analyzer::volumes::query_volume_space(Path::new("C:\\"));
        match scan_ntfs_volume(
            'C',
            "[C:]".into(),
            tot,
            free,
            ScanPerfProfile::Auto,
            MapColorScheme::ClassicWiz,
            &slot,
            &cancel,
            &prog,
            &|| {},
        ) {
            Ok(out) => {
                eprintln!(
                    "LIVE MFT PROFILE C: media={:?} threads={} chunk={}KB bitmap={} records={} files={} dirs={} read_parse={}ms assemble={}ms finalize={}ms total={}ms ram={:.1}MB bytes_read={:.1}MB usn={}",
                    out.profile.media_type,
                    out.profile.threads_used,
                    out.profile.chunk_bytes / 1024,
                    out.profile.bitmap_used,
                    out.profile.records_total,
                    out.snapshot.scanned_files,
                    out.snapshot.scanned_dirs,
                    out.profile.read_and_parse_ms,
                    out.profile.assemble_tree_ms,
                    out.profile.finalize_ms,
                    out.profile.total_ms,
                    out.profile.estimated_ram_bytes as f64 / (1024.0 * 1024.0),
                    out.profile.bytes_read as f64 / (1024.0 * 1024.0),
                    out.usn_baseline.is_some(),
                );
                assert!(out.snapshot.scanned_files > 0);
                assert!(out.snapshot.nodes.len() > 10);
            }
            Err(e) => {
                eprintln!("Live MFT scan skipped/error: {e}");
            }
        }
    }
}
