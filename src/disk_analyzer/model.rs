use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::config::MapColorScheme;
use crate::disk_analyzer::volumes::VolumeEntry;
use crate::i18n::{tr, Language};

pub const NO_NODE: u32 = u32::MAX;

/// Compact append-only UTF-8 string pool indexed by `(offset, len)`.
#[derive(Debug, Default, Clone)]
pub struct StringPool {
    data: String,
}

impl StringPool {
    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            data: String::with_capacity(bytes),
        }
    }

    pub fn push(&mut self, s: &str) -> (u32, u16) {
        let max_len = u16::MAX as usize;
        let clipped = if s.len() > max_len {
            let mut end = max_len;
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
            &s[..end]
        } else {
            s
        };
        let off = u32::try_from(self.data.len()).unwrap_or(u32::MAX);
        if off == u32::MAX {
            return (0, 0);
        }
        self.data.push_str(clipped);
        (off, clipped.len() as u16)
    }

    pub fn get(&self, off: u32, len: u16) -> &str {
        let start = off as usize;
        let end = start.saturating_add(len as usize);
        self.data.get(start..end).unwrap_or("")
    }
}

pub mod node_flags {
    pub const DIR: u16 = 0x0001;
    pub const COMPRESSED: u16 = 0x0002;
    pub const SPARSE: u16 = 0x0004;
    pub const CLOUD_PLACEHOLDER: u16 = 0x0008;
    pub const HARDLINK_DUP: u16 = 0x0010;
    pub const REPARSE_LINK: u16 = 0x0020;
    pub const RESIDENT: u16 = 0x0040;
    pub const WOF_COMPRESSED: u16 = 0x0080;
    pub const STATE_SHIFT: u16 = 8;
    pub const STATE_MASK: u16 = 0x0700;
}

/// Lifecycle state of a scanned file or folder encoded inside `FileNode.flags` (zero extra RAM).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileNodeState {
    #[default]
    Active = 0,
    RemovedFromSource = 1,
    MovedToRecycleBin = 2,
    PermanentlyDeleted = 3,
    Unavailable = 4,
    Unconfirmed = 5,
}

impl FileNodeState {
    #[inline]
    pub const fn from_bits(bits: u16) -> Self {
        match bits {
            1 => FileNodeState::RemovedFromSource,
            2 => FileNodeState::MovedToRecycleBin,
            3 => FileNodeState::PermanentlyDeleted,
            4 => FileNodeState::Unavailable,
            5 => FileNodeState::Unconfirmed,
            _ => FileNodeState::Active,
        }
    }

    pub const fn badge_label(self, lang: Language) -> Option<&'static str> {
        match (self, lang) {
            (FileNodeState::Active, _) => None,
            (FileNodeState::RemovedFromSource, Language::Ru) => Some("[Убран]"),
            (FileNodeState::RemovedFromSource, Language::En) => Some("[Removed]"),
            (FileNodeState::MovedToRecycleBin, Language::Ru) => Some("[В Корзине]"),
            (FileNodeState::MovedToRecycleBin, Language::En) => Some("[Recycled]"),
            (FileNodeState::PermanentlyDeleted, Language::Ru) => Some("[Удалён]"),
            (FileNodeState::PermanentlyDeleted, Language::En) => Some("[Deleted]"),
            (FileNodeState::Unavailable, Language::Ru) => Some("[Недоступен]"),
            (FileNodeState::Unavailable, Language::En) => Some("[Unavailable]"),
            (FileNodeState::Unconfirmed, Language::Ru) => Some("[Не подтверждено]"),
            (FileNodeState::Unconfirmed, Language::En) => Some("[Unconfirmed]"),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SubtreeDelta {
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub files: u32,
    pub dirs: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct FileNode {
    pub parent: u32,
    pub children_start: u32,
    pub children_len: u32,
    pub name_off: u32,
    pub name_len: u16,
    pub ext_id: u16,
    pub flags: u16,
    pub win_attrs: u16,
    pub logical_size: u64,
    pub physical_size: u64,
    pub file_count: u32,
    pub dir_count: u32,
    pub modified_unix: u32,
    #[allow(dead_code)]
    pub file_index: u64,
}

impl Default for FileNode {
    fn default() -> Self {
        Self {
            parent: NO_NODE,
            children_start: 0,
            children_len: 0,
            name_off: 0,
            name_len: 0,
            ext_id: 0,
            flags: 0,
            win_attrs: 0,
            logical_size: 0,
            physical_size: 0,
            file_count: 0,
            dir_count: 0,
            modified_unix: 0,
            file_index: 0,
        }
    }
}

impl FileNode {
    #[inline]
    pub const fn is_dir(&self) -> bool {
        (self.flags & node_flags::DIR) != 0
    }

    #[inline]
    pub const fn is_compressed(&self) -> bool {
        (self.flags & node_flags::COMPRESSED) != 0
    }

    #[inline]
    pub const fn is_sparse(&self) -> bool {
        (self.flags & node_flags::SPARSE) != 0
    }

    #[inline]
    pub const fn is_cloud(&self) -> bool {
        (self.flags & node_flags::CLOUD_PLACEHOLDER) != 0
    }

    #[inline]
    pub const fn is_hardlink_dup(&self) -> bool {
        (self.flags & node_flags::HARDLINK_DUP) != 0
    }

    #[inline]
    pub const fn is_reparse_link(&self) -> bool {
        (self.flags & node_flags::REPARSE_LINK) != 0
    }

    #[inline]
    pub const fn is_resident(&self) -> bool {
        (self.flags & node_flags::RESIDENT) != 0
    }

    #[inline]
    pub const fn is_wof_compressed(&self) -> bool {
        (self.flags & node_flags::WOF_COMPRESSED) != 0
    }

    #[inline]
    pub const fn state(&self) -> FileNodeState {
        FileNodeState::from_bits((self.flags & node_flags::STATE_MASK) >> node_flags::STATE_SHIFT)
    }

    #[inline]
    pub fn set_state(&mut self, state: FileNodeState) {
        self.flags =
            (self.flags & !node_flags::STATE_MASK) | ((state as u16) << node_flags::STATE_SHIFT);
    }

    #[inline]
    pub const fn is_active(&self) -> bool {
        matches!(self.state(), FileNodeState::Active)
    }

    #[inline]
    pub const fn size(&self, mode: SizeMode) -> u64 {
        match mode {
            SizeMode::Physical => self.physical_size,
            SizeMode::Logical => self.logical_size,
        }
    }

    pub fn attrs_string(&self) -> String {
        let mut s = String::with_capacity(5);
        if (self.win_attrs & 0x0001) != 0 {
            s.push('R');
        }
        if (self.win_attrs & 0x0002) != 0 {
            s.push('H');
        }
        if (self.win_attrs & 0x0004) != 0 {
            s.push('S');
        }
        if (self.win_attrs & 0x0800) != 0 || self.is_compressed() || self.is_wof_compressed() {
            s.push('C');
        }
        if (self.win_attrs & 0x0200) != 0 || self.is_sparse() {
            s.push('P');
        }
        s
    }
}

fn local_tz_offset_seconds() -> i64 {
    static OFFSET: OnceLock<i64> = OnceLock::new();
    *OFFSET.get_or_init(|| {
        #[cfg(target_os = "windows")]
        {
            #[repr(C)]
            struct SystemTime {
                year: u16,
                month: u16,
                day_of_week: u16,
                day: u16,
                hour: u16,
                minute: u16,
                second: u16,
                milliseconds: u16,
            }
            #[repr(C)]
            struct TimeZoneInformation {
                bias: i32,
                standard_name: [u16; 32],
                standard_date: SystemTime,
                standard_bias: i32,
                daylight_name: [u16; 32],
                daylight_date: SystemTime,
                daylight_bias: i32,
            }
            #[link(name = "kernel32")]
            extern "system" {
                fn GetTimeZoneInformation(lp_tzi: *mut TimeZoneInformation) -> u32;
            }
            const TIME_ZONE_ID_STANDARD: u32 = 1;
            const TIME_ZONE_ID_DAYLIGHT: u32 = 2;
            unsafe {
                let mut tzi: TimeZoneInformation = std::mem::zeroed();
                let state = GetTimeZoneInformation(&mut tzi);
                let mut total_bias_min = tzi.bias as i64;
                if state == TIME_ZONE_ID_STANDARD {
                    total_bias_min += tzi.standard_bias as i64;
                } else if state == TIME_ZONE_ID_DAYLIGHT {
                    total_bias_min += tzi.daylight_bias as i64;
                }
                // UTC = local + bias => local = UTC - bias
                -(total_bias_min * 60)
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            0
        }
    })
}

/// Converts Unix timestamp (seconds) into local `"DD.MM.YYYY HH:MM"` using Howard Hinnant's civil-from-days formula.
pub fn format_unix_datetime(ts: u32) -> String {
    if ts == 0 {
        return "—".to_string();
    }
    let local_secs = (ts as i64).saturating_add(local_tz_offset_seconds());
    let days = local_secs.div_euclid(86_400);
    let secs_of_day = local_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{d:02}.{m:02}.{year:04} {hour:02}:{minute:02}")
}

/// Converts HSV (`h_deg` in `0..360`, `s`/`v` in `0..1`) into RGB bytes.
pub fn hsv_to_rgb(h_deg: f32, s: f32, v: f32) -> [u8; 3] {
    let h = h_deg.rem_euclid(360.0);
    let s = s.clamp(0.0, 1.0);
    let v = v.clamp(0.0, 1.0);
    let c = v * s;
    let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
    let m = v - c;
    let (r1, g1, b1) = match h {
        h if h < 60.0 => (c, x, 0.0),
        h if h < 120.0 => (x, c, 0.0),
        h if h < 180.0 => (0.0, c, x),
        h if h < 240.0 => (0.0, x, c),
        h if h < 300.0 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    [
        ((r1 + m) * 255.0).round().clamp(0.0, 255.0) as u8,
        ((g1 + m) * 255.0).round().clamp(0.0, 255.0) as u8,
        ((b1 + m) * 255.0).round().clamp(0.0, 255.0) as u8,
    ]
}

fn rgb_to_hsv(rgb: [u8; 3]) -> (f32, f32, f32) {
    let r = rgb[0] as f32 / 255.0;
    let g = rgb[1] as f32 / 255.0;
    let b = rgb[2] as f32 / 255.0;
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let delta = max - min;
    let h = if delta <= 1e-6 {
        0.0
    } else if (max - r).abs() <= 1e-6 {
        60.0 * (((g - b) / delta).rem_euclid(6.0))
    } else if (max - g).abs() <= 1e-6 {
        60.0 * (((b - r) / delta) + 2.0)
    } else {
        60.0 * (((r - g) / delta) + 4.0)
    };
    let s = if max <= 1e-6 { 0.0 } else { delta / max };
    (h, s, max)
}

/// Visual theme styling for treemap & sunburst gaps, nested folder headers, and outlines.
#[derive(Debug, Clone, Copy)]
pub struct MapThemeStyle {
    pub gap_rgb: [u8; 3],
    pub header_bg_rgb: [u8; 3],
    pub header_text_rgb: [u8; 3],
    pub border_rgb: [u8; 3],
    pub gap_px: f32,
}

pub fn map_theme_style(scheme: MapColorScheme, is_dark: bool) -> MapThemeStyle {
    if is_dark {
        match scheme {
            MapColorScheme::ClassicWiz => MapThemeStyle {
                gap_rgb: [36, 38, 42],
                header_bg_rgb: [50, 52, 56],
                header_text_rgb: [232, 236, 242],
                border_rgb: [24, 26, 30],
                gap_px: 0.0,
            },
            MapColorScheme::CyberNeon => MapThemeStyle {
                gap_rgb: [8, 12, 22],
                header_bg_rgb: [18, 30, 48],
                header_text_rgb: [220, 245, 255],
                border_rgb: [30, 88, 122],
                gap_px: 1.0,
            },
            MapColorScheme::SoftFlat => MapThemeStyle {
                gap_rgb: [52, 58, 68],
                header_bg_rgb: [66, 73, 84],
                header_text_rgb: [236, 240, 246],
                border_rgb: [40, 45, 54],
                gap_px: 1.0,
            },
            MapColorScheme::SunsetMetal => MapThemeStyle {
                gap_rgb: [24, 21, 28],
                header_bg_rgb: [40, 36, 48],
                header_text_rgb: [244, 236, 222],
                border_rgb: [72, 62, 52],
                gap_px: 1.0,
            },
        }
    } else {
        match scheme {
            MapColorScheme::ClassicWiz => MapThemeStyle {
                gap_rgb: [216, 222, 230],
                header_bg_rgb: [228, 233, 240],
                header_text_rgb: [34, 40, 48],
                border_rgb: [152, 162, 174],
                gap_px: 0.0,
            },
            MapColorScheme::CyberNeon => MapThemeStyle {
                gap_rgb: [204, 220, 236],
                header_bg_rgb: [218, 234, 248],
                header_text_rgb: [18, 42, 68],
                border_rgb: [92, 148, 196],
                gap_px: 1.0,
            },
            MapColorScheme::SoftFlat => MapThemeStyle {
                gap_rgb: [224, 228, 234],
                header_bg_rgb: [236, 240, 244],
                header_text_rgb: [42, 48, 58],
                border_rgb: [180, 188, 198],
                gap_px: 1.0,
            },
            MapColorScheme::SunsetMetal => MapThemeStyle {
                gap_rgb: [220, 214, 206],
                header_bg_rgb: [234, 228, 220],
                header_text_rgb: [54, 44, 38],
                border_rgb: [164, 146, 130],
                gap_px: 1.0,
            },
        }
    }
}

/// Curated 28-color high-contrast WizTree rainbow palette with golden-angle overflow.
pub fn palette_color_for_rank(rank: usize, scheme: MapColorScheme) -> [u8; 3] {
    // Luminous WizTree-authentic jewel tones (bright centers + clean contrast)
    const WIZ_CLASSIC: [[u8; 3]; 28] = [
        [32, 138, 232],  // 0: vibrant cobalt/sky blue
        [34, 178, 56],   // 1: emerald green
        [208, 46, 162],  // 2: vivid magenta
        [228, 122, 22],  // 3: warm tangerine
        [188, 184, 24],  // 4: olive-gold
        [220, 44, 48],   // 5: crimson
        [98, 108, 236],  // 6: periwinkle
        [28, 174, 184],  // 7: bright cyan
        [154, 62, 218],  // 8: amethyst
        [124, 192, 34],  // 9: meadow lime
        [224, 72, 132],  // 10: berry rose
        [28, 174, 124],  // 11: turquoise
        [236, 152, 26],  // 12: honey gold
        [54, 146, 224],  // 13: steel blue
        [224, 92, 66],   // 14: coral
        [36, 164, 144],  // 15: jade
        [174, 198, 36],  // 16: chartreuse
        [186, 62, 214],  // 17: orchid
        [56, 184, 218],  // 18: cerulean
        [222, 68, 36],   // 19: vermilion
        [96, 86, 224],   // 20: indigo
        [218, 118, 160], // 21: dusty rose
        [66, 194, 104],  // 22: spring green
        [206, 146, 46],  // 23: bronze
        [48, 156, 192],  // 24: ocean
        [196, 54, 108],  // 25: wine
        [112, 184, 62],  // 26: moss
        [144, 104, 224], // 27: lavender
    ];

    let base = if rank < WIZ_CLASSIC.len() {
        WIZ_CLASSIC[rank]
    } else {
        let hue = (rank as f32 * 137.508) % 360.0;
        let sat = match rank % 3 {
            0 => 0.80,
            1 => 0.72,
            _ => 0.86,
        };
        let val = match rank % 4 {
            0 => 0.86,
            1 => 0.80,
            2 => 0.90,
            _ => 0.78,
        };
        hsv_to_rgb(hue, sat, val)
    };

    match scheme {
        MapColorScheme::ClassicWiz => base,
        MapColorScheme::CyberNeon => {
            let (h, _, _) = rgb_to_hsv(base);
            hsv_to_rgb(h, 0.94, 0.98)
        }
        MapColorScheme::SoftFlat => {
            let (h, _, _) = rgb_to_hsv(base);
            hsv_to_rgb(h, 0.50, 0.87)
        }
        MapColorScheme::SunsetMetal => {
            // Shift subtly toward warm metallic jewel hues
            let (h, _, _) = rgb_to_hsv(base);
            let shifted = (h + 12.0).rem_euclid(360.0);
            hsv_to_rgb(shifted, 0.76, 0.84)
        }
    }
}

pub fn ext_description(ext_lower: &str, category: FileCategory, lang: Language) -> String {
    let ru = lang == Language::Ru;
    let s = match ext_lower {
        "" => if ru { "(без расширения)" } else { "(no extension)" },
        "dll" => if ru { "Расширение приложения" } else { "Application extension" },
        "sys" => if ru { "Системный файл" } else { "System file" },
        "exe" => if ru { "Приложение" } else { "Application" },
        "msi" => if ru { "Пакет установщика" } else { "Windows Installer package" },
        "dmp" => if ru { "Файл дампа памяти" } else { "Memory dump file" },
        "mkv" => if ru { "MKV — видеофайл" } else { "MKV video file" },
        "mp4" => if ru { "MP4 — видеофайл" } else { "MP4 video file" },
        "avi" => if ru { "AVI — видеофайл" } else { "AVI video file" },
        "mp3" => if ru { "MP3 — аудиофайл" } else { "MP3 audio file" },
        "flac" => if ru { "FLAC — аудиофайл" } else { "FLAC lossless audio" },
        "m4a" => if ru { "M4A — аудиофайл" } else { "M4A audio file" },
        "bin" => if ru { "Бинарный файл" } else { "Binary file" },
        "lib" => if ru { "Библиотека объектов" } else { "Object library" },
        "pak" => if ru { "Пакет ресурсов" } else { "Resource archive (PAK)" },
        "vsix" => if ru { "Расширение Visual Studio" } else { "Visual Studio extension" },
        "jar" => if ru { "Архив Java (JAR)" } else { "Java archive (JAR)" },
        "zip" => if ru { "ZIP — архив" } else { "ZIP archive" },
        "rar" => if ru { "RAR — архив" } else { "RAR archive" },
        "7z" => if ru { "7-Zip — архив" } else { "7-Zip archive" },
        "cab" => if ru { "CAB-архив" } else { "Cabinet archive" },
        "wim" => if ru { "Образ Windows (WIM)" } else { "Windows image (WIM)" },
        "iso" => if ru { "Образ диска (ISO)" } else { "Disc image (ISO)" },
        "js" => if ru { "Скрипт JavaScript" } else { "JavaScript file" },
        "ts" => if ru { "Исходник TypeScript" } else { "TypeScript file" },
        "rs" => if ru { "Исходник Rust" } else { "Rust source file" },
        "py" => if ru { "Скрипт Python" } else { "Python script" },
        "json" => if ru { "Данные JSON" } else { "JSON data file" },
        "db" => if ru { "Файл базы данных" } else { "Database file" },
        "png" => if ru { "Изображение PNG" } else { "PNG image" },
        "jpg" | "jpeg" => if ru { "Изображение JPEG" } else { "JPEG image" },
        "webp" => if ru { "Изображение WebP" } else { "WebP image" },
        "pdf" => if ru { "Документ PDF" } else { "PDF document" },
        "txt" => if ru { "Текстовый документ" } else { "Text document" },
        "tmp" => if ru { "Временный файл" } else { "Temporary file" },
        "log" => if ru { "Журнал / лог" } else { "Log file" },
        "dat" => if ru { "Файл данных (DAT)" } else { "Data file (DAT)" },
        _ => {
            return if matches!(category, FileCategory::Other) {
                let upper = ext_lower.to_ascii_uppercase();
                if ru {
                    format!("Файл «{upper}»")
                } else {
                    format!("{upper} file")
                }
            } else {
                category.label(lang).to_string()
            };
        }
    };
    s.to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SizeMode {
    #[default]
    Physical,
    Logical,
}

impl SizeMode {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (SizeMode::Physical, Language::Ru) => "На диске",
            (SizeMode::Physical, Language::En) => "On disk",
            (SizeMode::Logical, Language::Ru) => "Логический",
            (SizeMode::Logical, Language::En) => "Logical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MapMode {
    #[default]
    Modern,
    Classic,
    Sunburst,
}

impl MapMode {
    pub const ALL: [MapMode; 3] = [MapMode::Modern, MapMode::Classic, MapMode::Sunburst];

    pub fn label(self) -> &'static str {
        match self {
            MapMode::Modern => "Modern",
            MapMode::Classic => "Classic",
            MapMode::Sunburst => "Sunburst",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanEngine {
    NtfsMft,
    ParallelWalk,
    CsvImport,
}

impl ScanEngine {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (ScanEngine::NtfsMft, _) => "NTFS $MFT",
            (ScanEngine::ParallelWalk, Language::Ru) => "Многопоточный обход",
            (ScanEngine::ParallelWalk, Language::En) => "Parallel walk",
            (ScanEngine::CsvImport, Language::Ru) => "Импорт CSV",
            (ScanEngine::CsvImport, Language::En) => "CSV import",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileCategory {
    Video,
    Audio,
    Image,
    Archive,
    Executable,
    Document,
    Code,
    DiskImage,
    System,
    Other,
}

impl FileCategory {
    #[allow(dead_code)]
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (FileCategory::Video, Language::Ru) => "Видео",
            (FileCategory::Video, Language::En) => "Video",
            (FileCategory::Audio, Language::Ru) => "Аудио",
            (FileCategory::Audio, Language::En) => "Audio",
            (FileCategory::Image, Language::Ru) => "Изображения",
            (FileCategory::Image, Language::En) => "Images",
            (FileCategory::Archive, Language::Ru) => "Архивы",
            (FileCategory::Archive, Language::En) => "Archives",
            (FileCategory::Executable, Language::Ru) => "Программы",
            (FileCategory::Executable, Language::En) => "Programs",
            (FileCategory::Document, Language::Ru) => "Документы",
            (FileCategory::Document, Language::En) => "Documents",
            (FileCategory::Code, Language::Ru) => "Код и данные",
            (FileCategory::Code, Language::En) => "Code & Data",
            (FileCategory::DiskImage, Language::Ru) => "Образы дисков",
            (FileCategory::DiskImage, Language::En) => "Disk images",
            (FileCategory::System, Language::Ru) => "Системные",
            (FileCategory::System, Language::En) => "System",
            (FileCategory::Other, Language::Ru) => "Прочее",
            (FileCategory::Other, Language::En) => "Other",
        }
    }
}

fn shift_rgb(base: [u8; 3], ext_lower: &str) -> [u8; 3] {
    if ext_lower.is_empty() {
        return base;
    }
    let mut h: u32 = 2166136261;
    for b in ext_lower.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    let d1 = ((h & 0xFF) as i16 - 128) / 8; // -16..15
    let d2 = (((h >> 8) & 0xFF) as i16 - 128) / 10; // -12..12
    let d3 = (((h >> 16) & 0xFF) as i16 - 128) / 10;
    [
        (base[0] as i16 + d1).clamp(32, 240) as u8,
        (base[1] as i16 + d2).clamp(32, 240) as u8,
        (base[2] as i16 + d3).clamp(32, 240) as u8,
    ]
}

pub fn classify_ext(ext_lower: &str) -> (FileCategory, [u8; 3]) {
    let (cat, base) = match ext_lower {
        "mp4" | "mkv" | "avi" | "mov" | "wmv" | "flv" | "webm" | "m4v" | "mpg" | "mpeg"
        | "m2ts" | "vob" => (FileCategory::Video, [56, 152, 236]),
        "mp3" | "flac" | "wav" | "ogg" | "aac" | "m4a" | "wma" | "opus" | "aiff" | "mid" => {
            (FileCategory::Audio, [168, 92, 232])
        }
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "tiff" | "tif" | "svg" | "ico"
        | "psd" | "raw" | "cr2" | "nef" | "heic" | "avif" | "dds" | "tga" => {
            (FileCategory::Image, [38, 198, 166])
        }
        "zip" | "rar" | "7z" | "tar" | "gz" | "xz" | "bz2" | "zst" | "cab" | "pak" | "pck"
        | "wad" | "bundle" | "vpk" | "rpf" | "bsa" | "ba2" => {
            (FileCategory::Archive, [242, 168, 52])
        }
        "exe" | "dll" | "sys" | "msi" | "msix" | "appx" | "so" | "pyd" | "ocx" | "com"
        | "scr" | "bat" | "cmd" | "ps1" => (FileCategory::Executable, [232, 92, 108]),
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "rtf" | "md"
        | "odt" | "ods" | "csv" | "tsv" | "epub" | "djvu" => {
            (FileCategory::Document, [74, 194, 108])
        }
        "rs" | "js" | "ts" | "jsx" | "tsx" | "py" | "c" | "cpp" | "h" | "hpp" | "cs" | "java"
        | "go" | "json" | "toml" | "yaml" | "yml" | "xml" | "html" | "css" | "sql" | "db"
        | "sqlite" | "sqlite3" | "log" | "ini" | "cfg" | "lock" | "wasm" | "lib" | "obj"
        | "pdb" | "rlib" => (FileCategory::Code, [92, 184, 212]),
        "iso" | "img" | "vhd" | "vhdx" | "vmdk" | "vdi" | "qcow2" | "wim" | "esd" | "dmg"
        | "bin" => (FileCategory::DiskImage, [228, 122, 68]),
        "tmp" | "bak" | "old" | "dmp" | "etl" | "evtx" | "dat" | "cache" | "idx" | "manifest"
        | "cat" | "mui" | "mum" | "regtrans-ms" | "blf" => {
            (FileCategory::System, [132, 148, 174])
        }
        _ => (FileCategory::Other, [110, 128, 152]),
    };
    (cat, shift_rgb(base, ext_lower))
}

pub fn extract_ext_lower(name: &str) -> String {
    let Some(dot) = name.rfind('.') else {
        return String::new();
    };
    if dot == 0 || dot + 1 >= name.len() {
        return String::new();
    }
    let ext = &name[dot + 1..];
    if ext.len() > 16 || ext.contains([' ', '\\', '/']) {
        return String::new();
    }
    ext.to_ascii_lowercase()
}

#[derive(Debug, Clone)]
pub struct ExtStat {
    pub ext: String,
    pub category: FileCategory,
    pub color: [u8; 3],
    pub physical_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ExtRegistry {
    pub stats: Vec<ExtStat>,
    map: HashMap<String, u16>,
}

impl ExtRegistry {
    pub fn intern(&mut self, name: &str) -> u16 {
        let ext = extract_ext_lower(name);
        if let Some(&id) = self.map.get(&ext) {
            return id;
        }
        if self.stats.len() >= (u16::MAX as usize) - 1 {
            return 0;
        }
        let (category, color) = classify_ext(&ext);
        let id = self.stats.len() as u16;
        self.stats.push(ExtStat {
            ext: ext.clone(),
            category,
            color,
            physical_bytes: 0,
            logical_bytes: 0,
            file_count: 0,
        });
        self.map.insert(ext, id);
        id
    }

    pub fn add_file(&mut self, ext_id: u16, physical: u64, logical: u64) {
        if let Some(st) = self.stats.get_mut(ext_id as usize) {
            st.physical_bytes = st.physical_bytes.saturating_add(physical);
            st.logical_bytes = st.logical_bytes.saturating_add(logical);
            st.file_count = st.file_count.saturating_add(1);
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ScanProfile {
    pub read_and_parse_ms: u64,
    pub assemble_tree_ms: u64,
    pub finalize_ms: u64,
    pub total_ms: u64,
    pub records_total: u64,
    pub bytes_read: u64,
    pub bitmap_used: bool,
    pub estimated_ram_bytes: u64,
    pub threads_used: usize,
    pub chunk_bytes: usize,
    pub media_type: crate::disk_analyzer::volumes::DriveMediaType,
}

#[derive(Debug, Clone)]
pub struct ScanSnapshot {
    pub target_label: String,
    pub root_path: String,
    pub scan_engine: ScanEngine,
    #[allow(dead_code)]
    pub is_complete: bool,
    #[allow(dead_code)]
    pub is_cancelled: bool,
    #[allow(dead_code)]
    pub error: Option<String>,
    pub elapsed_ms: u64,
    pub scanned_files: u64,
    pub scanned_dirs: u64,
    #[allow(dead_code)]
    pub skipped_errors: u64,
    pub cloud_placeholders: u64,
    pub hardlink_dups: u64,
    #[allow(dead_code)]
    pub volume_total_bytes: u64,
    #[allow(dead_code)]
    pub volume_free_bytes: u64,
    pub nodes: Vec<FileNode>,
    pub children: Vec<u32>,
    pub strings: StringPool,
    pub ext_stats: Vec<ExtStat>,
    pub ext_order_phys: Vec<u16>,
    pub ext_order_log: Vec<u16>,
}

impl ScanSnapshot {
    pub fn node_name(&self, id: u32) -> &str {
        self.nodes
            .get(id as usize)
            .map(|n| self.strings.get(n.name_off, n.name_len))
            .unwrap_or("")
    }

    pub fn node_children(&self, id: u32) -> &[u32] {
        let Some(n) = self.nodes.get(id as usize) else {
            return &[];
        };
        let s = n.children_start as usize;
        let e = s.saturating_add(n.children_len as usize);
        self.children.get(s..e).unwrap_or(&[])
    }

    pub fn ancestors(&self, id: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut cur = id;
        let mut guard = 0usize;
        while let Some(n) = self.nodes.get(cur as usize) {
            out.push(cur);
            if n.parent == NO_NODE || n.parent == cur || guard > 512 {
                break;
            }
            cur = n.parent;
            guard += 1;
        }
        out.reverse();
        out
    }

    pub fn node_path(&self, id: u32) -> String {
        let chain = self.ancestors(id);
        if chain.is_empty() {
            return self.root_path.clone();
        }
        let is_abs_root = |s: &str| {
            let b = s.as_bytes();
            (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':') || s.starts_with("\\\\")
        };
        let mut out = String::new();
        for (i, nid) in chain.into_iter().enumerate() {
            let part = self.node_name(nid);
            if i == 0 {
                if !part.is_empty() {
                    out.push_str(part);
                } else {
                    out.push_str(&self.root_path);
                }
            } else if is_abs_root(part) {
                // Virtual merged multi-drive root (e.g. "[C:, D:]" -> "C:" -> "Users")
                out.clear();
                out.push_str(part);
            } else {
                if !out.is_empty() && !out.ends_with('\\') && !out.ends_with('/') {
                    out.push('\\');
                }
                out.push_str(part);
            }
        }
        out
    }

    /// Finds the `$Recycle.Bin` folder belonging to the same volume root as `node_id`, if present.
    fn find_volume_recycle_bin(&self, node_id: u32) -> Option<(u32, u32)> {
        let chain = self.ancestors(node_id);
        let is_vol_root = |s: &str| {
            let b = s.as_bytes();
            b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
        };
        let mut vol_root = *chain.first()?;
        for &anc in &chain {
            let nm = self.node_name(anc);
            if is_vol_root(nm) {
                vol_root = anc;
            }
        }
        for &cid in self.node_children(vol_root) {
            if let Some(cn) = self.nodes.get(cid as usize) {
                if cn.is_dir() && self.node_name(cid).eq_ignore_ascii_case("$RECYCLE.BIN") {
                    // Skip if the deleted node itself is already inside `$RECYCLE.BIN`
                    if chain.contains(&cid) {
                        return None;
                    }
                    return Some((vol_root, cid));
                }
            }
        }
        None
    }

    /// Updates a node's lifecycle state with physically accurate accounting:
    /// - `Unconfirmed`: flags node without subtracting any bytes/counters.
    /// - `MovedToRecycleBin`: moves size into `$RECYCLE.BIN` when present on the volume and NEVER
    ///   increases `volume_free_bytes`.
    /// - `PermanentlyDeleted`: zeroes subtree, updates ext stats/totals, and credits `volume_free_bytes`.
    /// - `RemovedFromSource` / `Unavailable`: subtracts from source folder/totals without crediting `volume_free_bytes`.
    pub fn apply_node_state(&mut self, node_id: u32, new_state: FileNodeState) -> SubtreeDelta {
        let idx = node_id as usize;
        if idx >= self.nodes.len() || node_id == 0 {
            return SubtreeDelta::default();
        }
        if new_state == FileNodeState::Active {
            self.nodes[idx].set_state(FileNodeState::Active);
            return SubtreeDelta::default();
        }
        if new_state == FileNodeState::Unconfirmed {
            // File was not confirmed removed — keep all sizes and counters untouched!
            self.nodes[idx].set_state(FileNodeState::Unconfirmed);
            return SubtreeDelta::default();
        }
        if !self.nodes[idx].is_active() {
            // Idempotent: sizes were already accounted for on a previous transition.
            self.nodes[idx].set_state(new_state);
            return SubtreeDelta::default();
        }

        let (delta, parent) = {
            let n = &self.nodes[idx];
            let d = if n.is_dir() {
                SubtreeDelta {
                    logical_bytes: n.logical_size,
                    physical_bytes: n.physical_size,
                    files: n.file_count,
                    dirs: n.dir_count.saturating_add(1),
                }
            } else {
                let fc = if n.logical_size > 0 || n.physical_size > 0 { 1 } else { 0 };
                SubtreeDelta {
                    logical_bytes: n.logical_size,
                    physical_bytes: n.physical_size,
                    files: fc,
                    dirs: 0,
                }
            };
            (d, n.parent)
        };

        let recycle_bin_target = if new_state == FileNodeState::MovedToRecycleBin {
            self.find_volume_recycle_bin(node_id)
        } else {
            None
        };
        let keep_ext_and_volume_totals = recycle_bin_target.is_some();

        let mut stack = vec![node_id];
        while let Some(cur) = stack.pop() {
            let ci = cur as usize;
            if ci >= self.nodes.len() {
                continue;
            }
            let (is_dir, is_hl, ext_id, lsz, psz, s, len) = {
                let n = &mut self.nodes[ci];
                let info = (
                    n.is_dir(),
                    n.is_hardlink_dup(),
                    n.ext_id,
                    n.logical_size,
                    n.physical_size,
                    n.children_start as usize,
                    n.children_len as usize,
                );
                n.logical_size = 0;
                n.physical_size = 0;
                n.file_count = 0;
                n.dir_count = 0;
                n.set_state(new_state);
                info
            };
            if is_dir {
                if let Some(slice) = self.children.get(s..s.saturating_add(len)) {
                    for &cid in slice {
                        stack.push(cid);
                    }
                }
            } else if !is_hl && !keep_ext_and_volume_totals {
                if let Some(st) = self.ext_stats.get_mut(ext_id as usize) {
                    st.physical_bytes = st.physical_bytes.saturating_sub(psz);
                    st.logical_bytes = st.logical_bytes.saturating_sub(lsz);
                    st.file_count = st.file_count.saturating_sub(1);
                }
            }
        }

        let mut p = parent;
        let mut guard = 0usize;
        while p != NO_NODE && (p as usize) < self.nodes.len() && guard < 512 {
            let pn = &mut self.nodes[p as usize];
            pn.logical_size = pn.logical_size.saturating_sub(delta.logical_bytes);
            pn.physical_size = pn.physical_size.saturating_sub(delta.physical_bytes);
            pn.file_count = pn.file_count.saturating_sub(delta.files);
            pn.dir_count = pn.dir_count.saturating_sub(delta.dirs);
            if pn.parent == p {
                break;
            }
            p = pn.parent;
            guard += 1;
        }

        if let Some((_vol_root, rb_id)) = recycle_bin_target {
            // Re-credit the recycled payload into `$RECYCLE.BIN` and its ancestors so total
            // volume usage remains physically accurate while the source folder shrinks.
            let mut cur = rb_id;
            let mut g = 0usize;
            while cur != NO_NODE && (cur as usize) < self.nodes.len() && g < 512 {
                let cn = &mut self.nodes[cur as usize];
                cn.logical_size = cn.logical_size.saturating_add(delta.logical_bytes);
                cn.physical_size = cn.physical_size.saturating_add(delta.physical_bytes);
                cn.file_count = cn.file_count.saturating_add(delta.files);
                cn.dir_count = cn.dir_count.saturating_add(delta.dirs);
                if cn.parent == cur {
                    break;
                }
                cur = cn.parent;
                g += 1;
            }
        } else {
            self.scanned_files = self.scanned_files.saturating_sub(delta.files as u64);
            self.scanned_dirs = self.scanned_dirs.saturating_sub(delta.dirs as u64);
        }

        if new_state == FileNodeState::PermanentlyDeleted {
            let new_free = self.volume_free_bytes.saturating_add(delta.physical_bytes);
            self.volume_free_bytes = if self.volume_total_bytes > 0 {
                new_free.min(self.volume_total_bytes)
            } else {
                new_free
            };
        }

        delta
    }

    /// Zeroes out a permanently deleted node and its descendants in place.
    #[allow(dead_code)]
    pub fn zero_out_subtree(&mut self, node_id: u32) {
        let _ = self.apply_node_state(node_id, FileNodeState::PermanentlyDeleted);
    }

    /// Estimates heap RAM footprint of this snapshot's primary flat buffers.
    pub fn estimated_ram_bytes(&self) -> u64 {
        let nodes = self.nodes.capacity() * core::mem::size_of::<FileNode>();
        let children = self.children.capacity() * core::mem::size_of::<u32>();
        let strings = self.strings.data.capacity();
        let exts = self.ext_stats.capacity() * core::mem::size_of::<ExtStat>();
        (nodes + children + strings + exts) as u64
    }

    fn intern_ext_live(&mut self, name: &str, color_scheme: MapColorScheme) -> u16 {
        let ext_lower = extract_ext_lower(name);
        if let Some(pos) = self.ext_stats.iter().position(|e| e.ext == ext_lower) {
            return pos as u16;
        }
        if self.ext_stats.len() >= (u16::MAX as usize) - 1 {
            return 0;
        }
        let (category, _) = classify_ext(&ext_lower);
        let id = self.ext_stats.len() as u16;
        let color = palette_color_for_rank(id as usize, color_scheme);
        self.ext_stats.push(ExtStat {
            ext: ext_lower,
            category,
            color,
            physical_bytes: 0,
            logical_bytes: 0,
            file_count: 0,
        });
        id
    }

    /// Resolves a relative backslash-separated path (e.g. `"Games\\Foo\\a.bin"`) from `root_node = 0`.
    pub fn find_node_by_rel_path(&self, rel_path: &str) -> Option<u32> {
        let trimmed = rel_path.trim().trim_matches(['\\', '/']);
        if trimmed.is_empty() {
            return Some(0);
        }
        let mut cur = 0u32;
        for part in trimmed.split(['\\', '/']) {
            if part.is_empty() {
                continue;
            }
            let next = self
                .node_children(cur)
                .iter()
                .copied()
                .find(|&cid| self.node_name(cid).eq_ignore_ascii_case(part))?;
            cur = next;
        }
        Some(cur)
    }

    /// Returns `true` if `node_id` itself or any ancestor is `$RECYCLE.BIN`.
    pub fn is_node_under_recycle_bin(&self, node_id: u32) -> bool {
        self.ancestors(node_id)
            .into_iter()
            .any(|anc| self.node_name(anc).eq_ignore_ascii_case("$RECYCLE.BIN"))
    }

    /// Detaches `child_id` from `parent_id`'s slice inside `self.children` without rebuilding the tree.
    fn detach_child_from_parent(&mut self, parent_id: u32, child_id: u32) {
        let Some(pn) = self.nodes.get_mut(parent_id as usize) else {
            return;
        };
        let s = pn.children_start as usize;
        let len = pn.children_len as usize;
        let end = s.saturating_add(len);
        if end > self.children.len() {
            return;
        }
        if let Some(pos) = self.children[s..end].iter().position(|&c| c == child_id) {
            if len > 1 {
                self.children[s + pos] = self.children[end - 1];
            }
            pn.children_len = pn.children_len.saturating_sub(1);
        }
    }

    /// Attaches `child_id` to `parent_id`'s slice in `self.children` (relocating to the tail when needed).
    fn attach_child_to_parent(&mut self, parent_id: u32, child_id: u32) {
        let Some((s, len)) = self
            .nodes
            .get(parent_id as usize)
            .map(|p| (p.children_start as usize, p.children_len as usize))
        else {
            return;
        };
        let end = s.saturating_add(len);
        if end <= self.children.len() && self.children[s..end].contains(&child_id) {
            return;
        }
        let new_start = if end == self.children.len() {
            self.children.push(child_id);
            s
        } else {
            let ns = self.children.len();
            if end <= self.children.len() {
                self.children.extend_from_within(s..end);
            }
            self.children.push(child_id);
            ns
        };
        if let Some(pn) = self.nodes.get_mut(parent_id as usize) {
            pn.children_start = new_start as u32;
            pn.children_len = (len + 1) as u32;
        }
        if let Some(cn) = self.nodes.get_mut(child_id as usize) {
            cn.parent = parent_id;
        }
    }

    fn sort_parent_children_by_phys(&mut self, parent_id: u32) {
        let Some((s, len)) = self
            .nodes
            .get(parent_id as usize)
            .map(|p| (p.children_start as usize, p.children_len as usize))
        else {
            return;
        };
        let end = s.saturating_add(len);
        if len <= 1 || end > self.children.len() {
            return;
        }
        let nodes = &self.nodes;
        self.children[s..end].sort_unstable_by(|&a, &b| {
            let pa = nodes.get(a as usize).map_or(0, |n| n.physical_size);
            let pb = nodes.get(b as usize).map_or(0, |n| n.physical_size);
            pb.cmp(&pa)
        });
    }

    /// Incrementally inserts a newly created file or directory under `parent_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_live_child(
        &mut self,
        parent_id: u32,
        name: &str,
        is_dir: bool,
        logical_size: u64,
        physical_size: u64,
        modified_unix: u32,
        file_index: u64,
        color_scheme: MapColorScheme,
    ) -> Option<u32> {
        if name.is_empty()
            || (parent_id as usize) >= self.nodes.len()
            || !self.nodes[parent_id as usize].is_dir()
            || self.nodes.len() >= (u32::MAX as usize) - 16
        {
            return None;
        }
        // Avoid duplicating an active child with the exact same name under the same parent.
        if let Some(&existing) = self
            .node_children(parent_id)
            .iter()
            .find(|&&cid| self.nodes[cid as usize].is_active() && self.node_name(cid).eq_ignore_ascii_case(name))
        {
            if !is_dir {
                self.update_live_file_size(existing, logical_size, physical_size, modified_unix);
            }
            return Some(existing);
        }

        let (name_off, name_len) = self.strings.push(name);
        let ext_id = if is_dir {
            0
        } else {
            self.intern_ext_live(name, color_scheme)
        };

        let nid = self.nodes.len() as u32;
        self.nodes.push(FileNode {
            parent: parent_id,
            name_off,
            name_len,
            ext_id,
            flags: if is_dir { node_flags::DIR } else { 0 },
            logical_size: if is_dir { 0 } else { logical_size },
            physical_size: if is_dir { 0 } else { physical_size },
            modified_unix,
            file_index,
            ..Default::default()
        });
        self.attach_child_to_parent(parent_id, nid);
        self.sort_parent_children_by_phys(parent_id);

        let d_log = if is_dir { 0 } else { logical_size };
        let d_phys = if is_dir { 0 } else { physical_size };
        let d_files = u32::from(!is_dir);
        let d_dirs = u32::from(is_dir);

        if !is_dir {
            if let Some(st) = self.ext_stats.get_mut(ext_id as usize) {
                st.physical_bytes = st.physical_bytes.saturating_add(d_phys);
                st.logical_bytes = st.logical_bytes.saturating_add(d_log);
                st.file_count = st.file_count.saturating_add(1);
            }
        }
        let mut p = parent_id;
        let mut guard = 0usize;
        while p != NO_NODE && (p as usize) < self.nodes.len() && guard < 512 {
            let pn = &mut self.nodes[p as usize];
            pn.logical_size = pn.logical_size.saturating_add(d_log);
            pn.physical_size = pn.physical_size.saturating_add(d_phys);
            pn.file_count = pn.file_count.saturating_add(d_files);
            pn.dir_count = pn.dir_count.saturating_add(d_dirs);
            if pn.parent == p {
                break;
            }
            p = pn.parent;
            guard += 1;
        }
        self.scanned_files = self.scanned_files.saturating_add(d_files as u64);
        self.scanned_dirs = self.scanned_dirs.saturating_add(d_dirs as u64);
        if d_phys > 0 {
            self.volume_free_bytes = self.volume_free_bytes.saturating_sub(d_phys);
        }
        self.resort_ext_orders();
        Some(nid)
    }

    /// Renames a live node in place, updating extension statistics when a file extension changes.
    pub fn rename_live_node(&mut self, node_id: u32, new_name: &str, color_scheme: MapColorScheme) {
        let idx = node_id as usize;
        if idx >= self.nodes.len() || node_id == 0 || new_name.is_empty() {
            return;
        }
        let (is_dir, is_active, is_hl, old_ext, lsz, psz) = {
            let n = &self.nodes[idx];
            (
                n.is_dir(),
                n.is_active(),
                n.is_hardlink_dup(),
                n.ext_id,
                n.logical_size,
                n.physical_size,
            )
        };
        let (off, len) = self.strings.push(new_name);
        self.nodes[idx].name_off = off;
        self.nodes[idx].name_len = len;

        if !is_dir && is_active && !is_hl {
            let new_ext = self.intern_ext_live(new_name, color_scheme);
            if new_ext != old_ext {
                if let Some(old_st) = self.ext_stats.get_mut(old_ext as usize) {
                    old_st.physical_bytes = old_st.physical_bytes.saturating_sub(psz);
                    old_st.logical_bytes = old_st.logical_bytes.saturating_sub(lsz);
                    old_st.file_count = old_st.file_count.saturating_sub(1);
                }
                if let Some(new_st) = self.ext_stats.get_mut(new_ext as usize) {
                    new_st.physical_bytes = new_st.physical_bytes.saturating_add(psz);
                    new_st.logical_bytes = new_st.logical_bytes.saturating_add(lsz);
                    new_st.file_count = new_st.file_count.saturating_add(1);
                }
                self.nodes[idx].ext_id = new_ext;
                self.resort_ext_orders();
            }
        }
    }

    /// Moves a live node to `new_parent` (or marks it `MovedToRecycleBin` when moved into `$RECYCLE.BIN`).
    pub fn move_live_node(
        &mut self,
        node_id: u32,
        new_parent: u32,
        new_name: &str,
        color_scheme: MapColorScheme,
    ) -> bool {
        let idx = node_id as usize;
        if idx >= self.nodes.len() || (new_parent as usize) >= self.nodes.len() || node_id == 0 {
            return false;
        }
        if !self.nodes[new_parent as usize].is_dir() {
            return false;
        }
        // Moving into `$RECYCLE.BIN` preserves the struck-through entry at the original location
        // while crediting `$RECYCLE.BIN` and keeping `volume_free_bytes` untouched.
        if self.is_node_under_recycle_bin(new_parent) && !self.is_node_under_recycle_bin(node_id) {
            self.apply_node_state(node_id, FileNodeState::MovedToRecycleBin);
            return true;
        }
        // Cycle guard: never move a directory inside itself or its descendant.
        if self.ancestors(new_parent).contains(&node_id) {
            return false;
        }
        let old_parent = self.nodes[idx].parent;
        if old_parent == new_parent {
            if !new_name.is_empty() && !self.node_name(node_id).eq(new_name) {
                self.rename_live_node(node_id, new_name, color_scheme);
            }
            return true;
        }
        let (d_log, d_phys, d_files, d_dirs) = {
            let n = &self.nodes[idx];
            if !n.is_active() {
                (0, 0, 0, 0)
            } else if n.is_dir() {
                (n.logical_size, n.physical_size, n.file_count, n.dir_count.saturating_add(1))
            } else {
                (n.logical_size, n.physical_size, u32::from(n.logical_size > 0 || n.physical_size > 0), 0)
            }
        };

        // Subtract from old ancestor chain
        let mut p = old_parent;
        let mut guard = 0usize;
        while p != NO_NODE && (p as usize) < self.nodes.len() && guard < 512 {
            let pn = &mut self.nodes[p as usize];
            pn.logical_size = pn.logical_size.saturating_sub(d_log);
            pn.physical_size = pn.physical_size.saturating_sub(d_phys);
            pn.file_count = pn.file_count.saturating_sub(d_files);
            pn.dir_count = pn.dir_count.saturating_sub(d_dirs);
            if pn.parent == p {
                break;
            }
            p = pn.parent;
            guard += 1;
        }
        self.detach_child_from_parent(old_parent, node_id);
        self.attach_child_to_parent(new_parent, node_id);
        if !new_name.is_empty() && !self.node_name(node_id).eq(new_name) {
            self.rename_live_node(node_id, new_name, color_scheme);
        }

        // Add to new ancestor chain
        let mut np = new_parent;
        let mut g2 = 0usize;
        while np != NO_NODE && (np as usize) < self.nodes.len() && g2 < 512 {
            let pn = &mut self.nodes[np as usize];
            pn.logical_size = pn.logical_size.saturating_add(d_log);
            pn.physical_size = pn.physical_size.saturating_add(d_phys);
            pn.file_count = pn.file_count.saturating_add(d_files);
            pn.dir_count = pn.dir_count.saturating_add(d_dirs);
            if pn.parent == np {
                break;
            }
            np = pn.parent;
            g2 += 1;
        }
        self.sort_parent_children_by_phys(new_parent);
        true
    }

    /// Updates a live file's logical/physical size and modification timestamp incrementally.
    pub fn update_live_file_size(
        &mut self,
        node_id: u32,
        new_logical: u64,
        new_physical: u64,
        new_modified_unix: u32,
    ) {
        let idx = node_id as usize;
        if idx >= self.nodes.len() || node_id == 0 {
            return;
        }
        let (is_dir, is_active, is_hl, old_log, old_phys, ext_id, parent) = {
            let n = &self.nodes[idx];
            (
                n.is_dir(),
                n.is_active(),
                n.is_hardlink_dup(),
                n.logical_size,
                n.physical_size,
                n.ext_id,
                n.parent,
            )
        };
        if is_dir || !is_active {
            return;
        }
        let eff_phys = if is_hl { 0 } else { new_physical };
        let log_diff = new_logical as i128 - old_log as i128;
        let phys_diff = eff_phys as i128 - old_phys as i128;
        {
            let n = &mut self.nodes[idx];
            n.logical_size = new_logical;
            n.physical_size = eff_phys;
            if new_modified_unix > 0 {
                n.modified_unix = new_modified_unix;
            }
        }
        if log_diff == 0 && phys_diff == 0 {
            return;
        }
        let add_signed = |base: u64, diff: i128| -> u64 {
            if diff >= 0 {
                base.saturating_add(diff as u64)
            } else {
                base.saturating_sub((-diff) as u64)
            }
        };
        if !is_hl {
            if let Some(st) = self.ext_stats.get_mut(ext_id as usize) {
                st.logical_bytes = add_signed(st.logical_bytes, log_diff);
                st.physical_bytes = add_signed(st.physical_bytes, phys_diff);
            }
        }
        let mut p = parent;
        let mut guard = 0usize;
        while p != NO_NODE && (p as usize) < self.nodes.len() && guard < 512 {
            let pn = &mut self.nodes[p as usize];
            pn.logical_size = add_signed(pn.logical_size, log_diff);
            pn.physical_size = add_signed(pn.physical_size, phys_diff);
            if pn.parent == p {
                break;
            }
            p = pn.parent;
            guard += 1;
        }
        if phys_diff != 0 {
            let updated_free = add_signed(self.volume_free_bytes, -phys_diff);
            self.volume_free_bytes = if self.volume_total_bytes > 0 {
                updated_free.min(self.volume_total_bytes)
            } else {
                updated_free
            };
        }
        self.sort_parent_children_by_phys(parent);
        self.resort_ext_orders();
    }

    fn resort_ext_orders(&mut self) {
        let stats = &self.ext_stats;
        self.ext_order_phys = (0..stats.len() as u16).collect();
        self.ext_order_phys
            .sort_unstable_by(|&a, &b| stats[b as usize].physical_bytes.cmp(&stats[a as usize].physical_bytes));
        self.ext_order_log = (0..stats.len() as u16).collect();
        self.ext_order_log
            .sort_unstable_by(|&a, &b| stats[b as usize].logical_bytes.cmp(&stats[a as usize].logical_bytes));
    }

    #[inline]
    pub fn node_size(&self, id: u32, mode: SizeMode) -> u64 {
        self.nodes.get(id as usize).map_or(0, |n| n.size(mode))
    }

    pub fn node_color(&self, id: u32) -> [u8; 3] {
        let Some(n) = self.nodes.get(id as usize) else {
            return hsv_to_rgb(205.0, 0.72, 0.85);
        };
        if n.is_dir() {
            // Walk down largest child up to 4 levels to reflect actual content color
            let mut cur = id;
            for _ in 0..4 {
                let children = self.node_children(cur);
                let Some(&first) = children.first() else {
                    break;
                };
                if let Some(c) = self.nodes.get(first as usize) {
                    if !c.is_dir() {
                        if let Some(st) = self.ext_stats.get(c.ext_id as usize) {
                            return st.color;
                        }
                    }
                    cur = first;
                } else {
                    break;
                }
            }
            let name = self.node_name(id);
            let mut h: u32 = 2166136261;
            for b in name.bytes() {
                h ^= b as u32;
                h = h.wrapping_mul(16777619);
            }
            hsv_to_rgb((h % 360) as f32, 0.68, 0.82)
        } else {
            self.ext_stats
                .get(n.ext_id as usize)
                .map_or_else(|| hsv_to_rgb(205.0, 0.62, 0.78), |st| st.color)
        }
    }

    pub fn apply_ranked_colors(&mut self, scheme: MapColorScheme) {
        let mut assigned = vec![false; self.ext_stats.len()];
        let mut rank = 0usize;
        for &ext_id in &self.ext_order_phys {
            if let Some(st) = self.ext_stats.get_mut(ext_id as usize) {
                if scheme == MapColorScheme::ClassicWiz && st.ext.is_empty() {
                    st.color = [116, 122, 132];
                } else {
                    st.color = palette_color_for_rank(rank, scheme);
                    rank += 1;
                }
                assigned[ext_id as usize] = true;
            }
        }
        let mut fallback_rank = rank;
        for (idx, st) in self.ext_stats.iter_mut().enumerate() {
            if !assigned[idx] {
                if scheme == MapColorScheme::ClassicWiz && st.ext.is_empty() {
                    st.color = [116, 122, 132];
                } else {
                    st.color = palette_color_for_rank(fallback_rank, scheme);
                    fallback_rank += 1;
                }
            }
        }
    }

    pub fn root_size(&self, mode: SizeMode) -> u64 {
        self.node_size(0, mode)
    }

    /// Computes CSR children slices sorted descending by `physical_size`,
    /// rolls up directory sizes/counts bottom-up safely (iterative post-order, zero recursion overflow),
    /// sorts extension tables for both size modes, and assigns high-contrast WizTree colors.
    pub fn finalize_tree(&mut self) {
        self.finalize_tree_with_scheme(MapColorScheme::ClassicWiz);
    }

    pub fn finalize_tree_with_scheme(&mut self, scheme: MapColorScheme) {
        let n = self.nodes.len();
        if n == 0 {
            self.children.clear();
            self.ext_order_phys.clear();
            self.ext_order_log.clear();
            return;
        }

        // Count direct children per parent
        let mut counts = vec![0u32; n];
        for (i, node) in self.nodes.iter().enumerate() {
            if i == 0 {
                continue;
            }
            let p = node.parent as usize;
            if p < n {
                counts[p] = counts[p].saturating_add(1);
            }
        }

        // Prefix sums for CSR offsets
        let mut total_edges: usize = 0;
        let mut cursor = vec![0u32; n];
        for (i, node) in self.nodes.iter_mut().enumerate() {
            let start = total_edges as u32;
            node.children_start = start;
            node.children_len = counts[i];
            cursor[i] = start;
            total_edges = total_edges.saturating_add(counts[i] as usize);
        }

        self.children.clear();
        self.children.resize(total_edges, 0);
        for (i, node) in self.nodes.iter().enumerate() {
            if i == 0 {
                continue;
            }
            let p = node.parent as usize;
            if p < n {
                let pos = cursor[p] as usize;
                if pos < self.children.len() {
                    self.children[pos] = i as u32;
                    cursor[p] = cursor[p].saturating_add(1);
                }
            }
        }

        // Reset directory aggregates before bottom-up rollup
        for node in &mut self.nodes {
            if node.is_dir() {
                node.logical_size = 0;
                node.physical_size = 0;
                node.file_count = 0;
                node.dir_count = 0;
            }
        }

        // BFS order from root -> reverse gives safe bottom-up topological order
        let mut order = Vec::with_capacity(n);
        let mut visited = vec![false; n];
        order.push(0u32);
        visited[0] = true;
        let mut head = 0usize;
        while head < order.len() {
            let cur = order[head] as usize;
            head += 1;
            let s = self.nodes[cur].children_start as usize;
            let e = s.saturating_add(self.nodes[cur].children_len as usize);
            for &child in self.children.get(s..e).unwrap_or(&[]) {
                let ci = child as usize;
                if ci < n && !visited[ci] {
                    visited[ci] = true;
                    order.push(child);
                }
            }
        }

        for &id in order.iter().rev() {
            let i = id as usize;
            let p = self.nodes[i].parent as usize;
            if i == 0 || p >= n {
                continue;
            }
            let is_dir = self.nodes[i].is_dir();
            let log = self.nodes[i].logical_size;
            let phys = self.nodes[i].physical_size;
            let fc = if is_dir { self.nodes[i].file_count } else { 1 };
            let dc = if is_dir {
                self.nodes[i].dir_count.saturating_add(1)
            } else {
                0
            };
            let parent = &mut self.nodes[p];
            parent.logical_size = parent.logical_size.saturating_add(log);
            parent.physical_size = parent.physical_size.saturating_add(phys);
            parent.file_count = parent.file_count.saturating_add(fc);
            parent.dir_count = parent.dir_count.saturating_add(dc);
        }

        // Sort each directory's children descending by physical size (tie-break logical)
        for i in 0..n {
            let s = self.nodes[i].children_start as usize;
            let e = s.saturating_add(self.nodes[i].children_len as usize);
            if e - s > 1 {
                if let Some(slice) = self.children.get_mut(s..e) {
                    let nodes = &self.nodes;
                    slice.sort_unstable_by(|&a, &b| {
                        let na = &nodes[a as usize];
                        let nb = &nodes[b as usize];
                        nb.physical_size
                            .cmp(&na.physical_size)
                            .then_with(|| nb.logical_size.cmp(&na.logical_size))
                    });
                }
            }
        }

        self.ext_order_phys = (0..self.ext_stats.len() as u16)
            .filter(|&i| self.ext_stats[i as usize].file_count > 0)
            .collect();
        let ext_stats = &self.ext_stats;
        self.ext_order_phys.sort_unstable_by(|&a, &b| {
            ext_stats[b as usize]
                .physical_bytes
                .cmp(&ext_stats[a as usize].physical_bytes)
                .then_with(|| {
                    ext_stats[b as usize]
                        .file_count
                        .cmp(&ext_stats[a as usize].file_count)
                })
        });

        self.ext_order_log = self.ext_order_phys.clone();
        self.ext_order_log.sort_unstable_by(|&a, &b| {
            ext_stats[b as usize]
                .logical_bytes
                .cmp(&ext_stats[a as usize].logical_bytes)
                .then_with(|| {
                    ext_stats[b as usize]
                        .file_count
                        .cmp(&ext_stats[a as usize].file_count)
                })
        });

        self.apply_ranked_colors(scheme);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanTarget {
    Volume {
        letter: char,
        label: String,
        fs: String,
        total_bytes: u64,
        free_bytes: u64,
        is_removable: bool,
    },
    Folder(PathBuf),
    MultiFolders(Vec<PathBuf>),
    MultiTargets {
        volumes: Vec<VolumeEntry>,
        folders: Vec<PathBuf>,
    },
    MftFile(PathBuf),
    CsvFile(PathBuf),
}

impl ScanTarget {
    pub fn display_label(&self, lang: Language) -> String {
        match self {
            ScanTarget::Volume { letter, label, .. } => {
                if label.is_empty() {
                    format!("[{letter}:]")
                } else {
                    format!("[{letter}:] {label}")
                }
            }
            ScanTarget::Folder(p) => p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| p.to_string_lossy().into_owned()),
            ScanTarget::MultiFolders(list) => match lang {
                Language::Ru => format!("Папки ({})", list.len()),
                Language::En => format!("Folders ({})", list.len()),
            },
            ScanTarget::MultiTargets { volumes, folders } => {
                if folders.is_empty() && !volumes.is_empty() {
                    let letters = volumes
                        .iter()
                        .map(|v| format!("{}:", v.letter))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("[{letters}]")
                } else if volumes.is_empty() {
                    match lang {
                        Language::Ru => format!("Папки ({})", folders.len()),
                        Language::En => format!("Folders ({})", folders.len()),
                    }
                } else {
                    match lang {
                        Language::Ru => {
                            format!("Диски ({}) + папки ({})", volumes.len(), folders.len())
                        }
                        Language::En => {
                            format!("Drives ({}) + folders ({})", volumes.len(), folders.len())
                        }
                    }
                }
            }
            ScanTarget::MftFile(p) => {
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "$MFT".to_string());
                format!("MFT: {name}")
            }
            ScanTarget::CsvFile(p) => {
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "scan.csv".to_string());
                format!("CSV: {name}")
            }
        }
    }

    pub fn full_tooltip(&self, lang: Language) -> String {
        match self {
            ScanTarget::Volume {
                letter,
                label,
                fs,
                is_removable,
                ..
            } => {
                let kind = if *is_removable {
                    tr(lang, "съёмный", "removable")
                } else {
                    tr(lang, "локальный", "fixed")
                };
                if fs.is_empty() {
                    format!("{letter}:\\ — {label} ({kind})")
                } else {
                    format!("{letter}:\\ — {label} ({fs}, {kind})")
                }
            }
            ScanTarget::Folder(p) => p.to_string_lossy().into_owned(),
            ScanTarget::MultiFolders(list) => list
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("\n"),
            ScanTarget::MultiTargets { volumes, folders } => {
                let mut lines: Vec<String> = volumes
                    .iter()
                    .map(|v| format!("{}:\\ — {} ({})", v.letter, v.label, v.fs))
                    .collect();
                for f in folders {
                    lines.push(f.to_string_lossy().into_owned());
                }
                lines.join("\n")
            }
            ScanTarget::MftFile(p) | ScanTarget::CsvFile(p) => p.to_string_lossy().into_owned(),
        }
    }
}

/// Merges multiple independently scanned snapshots under a single virtual root node.
pub fn merge_snapshots(
    parts: Vec<ScanSnapshot>,
    label: String,
    scheme: MapColorScheme,
) -> ScanSnapshot {
    let mut strings = StringPool::with_capacity(
        parts
            .iter()
            .map(|p| p.strings.data.len())
            .sum::<usize>()
            .max(64 * 1024),
    );
    let mut ext_reg = ExtRegistry::default();
    let total_nodes_est = parts.iter().map(|p| p.nodes.len()).sum::<usize>() + 1;
    let mut nodes = Vec::with_capacity(total_nodes_est);

    let (r_off, r_len) = strings.push(&label);
    nodes.push(FileNode {
        parent: NO_NODE,
        name_off: r_off,
        name_len: r_len,
        flags: node_flags::DIR,
        ..Default::default()
    });

    let all_mft = !parts.is_empty() && parts.iter().all(|p| p.scan_engine == ScanEngine::NtfsMft);
    let mut scanned_files = 0u64;
    let mut scanned_dirs = 0u64;
    let mut skipped_errors = 0u64;
    let mut cloud_placeholders = 0u64;
    let mut hardlink_dups = 0u64;
    let mut volume_total_bytes = 0u64;
    let mut volume_free_bytes = 0u64;
    let mut elapsed_ms = 0u64;
    let mut is_cancelled = false;
    let mut root_paths = Vec::with_capacity(parts.len());

    for part in parts {
        if part.nodes.is_empty() {
            continue;
        }
        scanned_files = scanned_files.saturating_add(part.scanned_files);
        scanned_dirs = scanned_dirs.saturating_add(part.scanned_dirs).saturating_add(1);
        skipped_errors = skipped_errors.saturating_add(part.skipped_errors);
        cloud_placeholders = cloud_placeholders.saturating_add(part.cloud_placeholders);
        hardlink_dups = hardlink_dups.saturating_add(part.hardlink_dups);
        volume_total_bytes = volume_total_bytes.saturating_add(part.volume_total_bytes);
        volume_free_bytes = volume_free_bytes.saturating_add(part.volume_free_bytes);
        elapsed_ms = elapsed_ms.max(part.elapsed_ms);
        is_cancelled |= part.is_cancelled;
        root_paths.push(part.root_path.clone());

        let base_id = nodes.len() as u32;
        if (nodes.len() as u64) >= (u32::MAX as u64) - 16 {
            break;
        }
        for (i, n) in part.nodes.iter().enumerate() {
            if (nodes.len() as u64) >= (u32::MAX as u64) - 16 {
                break;
            }
            let raw_name = part.strings.get(n.name_off, n.name_len);
            let name = if i == 0 && raw_name.is_empty() {
                part.target_label.as_str()
            } else {
                raw_name
            };
            let (noff, nlen) = strings.push(name);
            let new_parent = if i == 0 || n.parent == NO_NODE {
                0
            } else {
                base_id.saturating_add(n.parent)
            };
            let ext_id = if n.is_dir() {
                0
            } else {
                let eid = ext_reg.intern(name);
                if !n.is_hardlink_dup() {
                    ext_reg.add_file(eid, n.physical_size, n.logical_size);
                }
                eid
            };
            nodes.push(FileNode {
                parent: new_parent,
                children_start: 0,
                children_len: 0,
                name_off: noff,
                name_len: nlen,
                ext_id,
                flags: n.flags,
                win_attrs: n.win_attrs,
                logical_size: n.logical_size,
                physical_size: n.physical_size,
                file_count: n.file_count,
                dir_count: n.dir_count,
                modified_unix: n.modified_unix,
                file_index: n.file_index,
            });
        }
    }

    let mut snap = ScanSnapshot {
        target_label: label,
        root_path: root_paths.join("; "),
        scan_engine: if all_mft {
            ScanEngine::NtfsMft
        } else {
            ScanEngine::ParallelWalk
        },
        is_complete: !is_cancelled,
        is_cancelled,
        error: None,
        elapsed_ms,
        scanned_files,
        scanned_dirs,
        skipped_errors,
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
    snap
}

fn split_csv_row(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes => {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    let _ = chars.next();
                } else {
                    in_quotes = false;
                }
            }
            '"' => in_quotes = true,
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    fields.push(cur);
    fields
}

/// Imports a WizTree-style or generic CSV (`File Name,Size,Allocated,...`) into a flat `ScanSnapshot`.
pub fn import_csv_snapshot(path: &Path) -> Result<ScanSnapshot, String> {
    let started = std::time::Instant::now();
    let file = File::open(path).map_err(|e| format!("Не удалось открыть CSV: {e}"))?;
    let reader = BufReader::new(file);

    let mut strings = StringPool::with_capacity(64 * 1024);
    let mut ext_reg = ExtRegistry::default();
    let root_label = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "scan.csv".to_string());
    let (r_off, r_len) = strings.push(&root_label);
    let mut nodes = vec![FileNode {
        parent: NO_NODE,
        name_off: r_off,
        name_len: r_len,
        flags: node_flags::DIR,
        ..Default::default()
    }];
    let mut dir_map: HashMap<String, u32> = HashMap::new();
    dir_map.insert(String::new(), 0);

    let mut col_path = 0usize;
    let mut col_size = 1usize;
    let mut col_alloc = Some(2usize);
    let mut header_seen = false;
    let mut scanned_files = 0u64;
    let mut scanned_dirs = 0u64;

    for line_res in reader.lines() {
        let Ok(raw_line) = line_res else { continue };
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }
        let cols = split_csv_row(line);
        if cols.len() < 2 {
            continue;
        }
        if !header_seen {
            let low0 = cols[0].to_ascii_lowercase();
            if low0.contains("file") || low0.contains("path") || low0.contains("name") || low0.contains("путь") {
                header_seen = true;
                col_alloc = None;
                for (idx, h) in cols.iter().enumerate() {
                    let hl = h.trim().to_ascii_lowercase();
                    if hl.contains("file name") || hl == "path" || hl == "name" || hl.contains("путь") {
                        col_path = idx;
                    } else if hl == "size" || hl.contains("logical") || hl.contains("размер") {
                        col_size = idx;
                    } else if hl.contains("allocated") || hl.contains("on disk") || hl.contains("диске") {
                        col_alloc = Some(idx);
                    }
                }
                continue;
            }
            header_seen = true;
        }

        let raw_path = cols.get(col_path).map(|s| s.trim()).unwrap_or("");
        if raw_path.is_empty() {
            continue;
        }
        let is_dir_row = raw_path.ends_with('\\') || raw_path.ends_with('/');
        if is_dir_row {
            continue; // directories are materialized automatically from file paths
        }
        let logical = cols
            .get(col_size)
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let physical = col_alloc
            .and_then(|ci| cols.get(ci))
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(logical);

        let parts: Vec<&str> = raw_path
            .split(['\\', '/'])
            .filter(|s| !s.is_empty())
            .collect();
        if parts.is_empty() {
            continue;
        }
        let mut parent_id = 0u32;
        let mut key_acc = String::new();
        for &seg in &parts[..parts.len() - 1] {
            if !key_acc.is_empty() {
                key_acc.push('\\');
            }
            key_acc.push_str(&seg.to_ascii_lowercase());
            if let Some(&existing) = dir_map.get(&key_acc) {
                parent_id = existing;
            } else {
                let (off, len) = strings.push(seg);
                let new_id = nodes.len() as u32;
                nodes.push(FileNode {
                    parent: parent_id,
                    name_off: off,
                    name_len: len,
                    flags: node_flags::DIR,
                    ..Default::default()
                });
                dir_map.insert(key_acc.clone(), new_id);
                parent_id = new_id;
                scanned_dirs += 1;
            }
        }
        let fname = parts[parts.len() - 1];
        let (off, len) = strings.push(fname);
        let ext_id = ext_reg.intern(fname);
        ext_reg.add_file(ext_id, physical, logical);
        nodes.push(FileNode {
            parent: parent_id,
            name_off: off,
            name_len: len,
            ext_id,
            flags: 0,
            logical_size: logical,
            physical_size: physical,
            ..Default::default()
        });
        scanned_files += 1;
    }

    let mut snap = ScanSnapshot {
        target_label: format!("CSV: {root_label}"),
        root_path: path.to_string_lossy().into_owned(),
        scan_engine: ScanEngine::CsvImport,
        is_complete: true,
        is_cancelled: false,
        error: None,
        elapsed_ms: started.elapsed().as_millis() as u64,
        scanned_files,
        scanned_dirs,
        skipped_errors: 0,
        cloud_placeholders: 0,
        hardlink_dups: 0,
        volume_total_bytes: 0,
        volume_free_bytes: 0,
        nodes,
        children: Vec::new(),
        strings,
        ext_stats: ext_reg.stats,
        ext_order_phys: Vec::new(),
        ext_order_log: Vec::new(),
    };
    snap.finalize_tree();
    Ok(snap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_pool_and_tree_rollup_work_accurately() {
        let mut pool = StringPool::default();
        let (r0, l0) = pool.push("C:");
        let (d0, dl0) = pool.push("Media");
        let (f0, fl0) = pool.push("movie.mkv");
        let (f1, fl1) = pool.push("sparse.bin");

        let mut ext = ExtRegistry::default();
        let mkv = ext.intern("movie.mkv");
        let bin = ext.intern("sparse.bin");
        ext.add_file(mkv, 2048, 2000);
        ext.add_file(bin, 0, 50_000);

        let mut snap = ScanSnapshot {
            target_label: "[C:] Local".into(),
            root_path: "C:\\".into(),
            scan_engine: ScanEngine::NtfsMft,
            is_complete: true,
            is_cancelled: false,
            error: None,
            elapsed_ms: 1,
            scanned_files: 2,
            scanned_dirs: 1,
            skipped_errors: 0,
            cloud_placeholders: 0,
            hardlink_dups: 0,
            volume_total_bytes: 100_000,
            volume_free_bytes: 50_000,
            nodes: vec![
                FileNode {
                    parent: NO_NODE,
                    name_off: r0,
                    name_len: l0,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: d0,
                    name_len: dl0,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
                FileNode {
                    parent: 1,
                    name_off: f0,
                    name_len: fl0,
                    ext_id: mkv,
                    logical_size: 2000,
                    physical_size: 2048,
                    ..Default::default()
                },
                FileNode {
                    parent: 1,
                    name_off: f1,
                    name_len: fl1,
                    ext_id: bin,
                    logical_size: 50_000,
                    physical_size: 0,
                    ..Default::default()
                },
            ],
            children: Vec::new(),
            strings: pool,
            ext_stats: ext.stats,
            ext_order_phys: Vec::new(),
            ext_order_log: Vec::new(),
        };
        snap.finalize_tree();

        assert_eq!(snap.root_size(SizeMode::Physical), 2048);
        assert_eq!(snap.root_size(SizeMode::Logical), 52_000);
        assert_eq!(snap.nodes[0].file_count, 2);
        assert_eq!(snap.nodes[0].dir_count, 1);
        assert_eq!(snap.node_path(2), "C:\\Media\\movie.mkv");
        assert_eq!(snap.ext_order_phys[0], mkv);
        assert_eq!(snap.ext_order_log[0], bin);
        assert_eq!(classify_ext("mkv").0, FileCategory::Video);
    }

    #[test]
    fn imports_wiztree_style_csv() {
        let dir = std::env::temp_dir().join(format!("trix_csv_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let csv_path = dir.join("sample.csv");
        std::fs::write(
            &csv_path,
            "File Name,Size,Allocated\n\"C:\\\",1024,4096\n\"C:\\Docs\\report.pdf\",1024,4096\n",
        )
        .expect("write csv");

        let snap = import_csv_snapshot(&csv_path).expect("import csv");
        assert_eq!(snap.scanned_files, 1);
        assert_eq!(snap.root_size(SizeMode::Logical), 1024);
        assert_eq!(snap.root_size(SizeMode::Physical), 4096);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn formats_datetime_attrs_and_ranked_distinct_colors() {
        assert_eq!(format_unix_datetime(0), "—");
        let dt = format_unix_datetime(1_735_689_600);
        assert!(dt.len() == 16 && dt.contains('.') && dt.contains(':'), "got {dt}");

        let node = FileNode {
            win_attrs: 0x0001 | 0x0002 | 0x0004,
            flags: node_flags::COMPRESSED | node_flags::SPARSE,
            ..Default::default()
        };
        assert_eq!(node.attrs_string(), "RHSCP");

        for scheme in MapColorScheme::ALL {
            let mut seen = std::collections::HashSet::new();
            for rank in 0..16 {
                let c = palette_color_for_rank(rank, scheme);
                assert!(seen.insert(c), "duplicate color at rank {rank} in {scheme:?}");
            }
        }

        // Verify merge_snapshots rolls up sizes across multiple roots
        let make_part = |root: &str, fname: &str, bytes: u64| {
            let mut pool = StringPool::default();
            let (roff, rlen) = pool.push(root);
            let (foff, flen) = pool.push(fname);
            let mut ext = ExtRegistry::default();
            let eid = ext.intern(fname);
            ext.add_file(eid, bytes, bytes);
            let mut s = ScanSnapshot {
                target_label: root.to_string(),
                root_path: root.to_string(),
                scan_engine: ScanEngine::NtfsMft,
                is_complete: true,
                is_cancelled: false,
                error: None,
                elapsed_ms: 10,
                scanned_files: 1,
                scanned_dirs: 0,
                skipped_errors: 0,
                cloud_placeholders: 0,
                hardlink_dups: 0,
                volume_total_bytes: 1000,
                volume_free_bytes: 500,
                nodes: vec![
                    FileNode {
                        parent: NO_NODE,
                        name_off: roff,
                        name_len: rlen,
                        flags: node_flags::DIR,
                        ..Default::default()
                    },
                    FileNode {
                        parent: 0,
                        name_off: foff,
                        name_len: flen,
                        ext_id: eid,
                        logical_size: bytes,
                        physical_size: bytes,
                        ..Default::default()
                    },
                ],
                children: Vec::new(),
                strings: pool,
                ext_stats: ext.stats,
                ext_order_phys: Vec::new(),
                ext_order_log: Vec::new(),
            };
            s.finalize_tree();
            s
        };

        let merged = merge_snapshots(
            vec![
                make_part("C:", "a.dll", 4096),
                make_part("D:", "b.mkv", 8192),
            ],
            "[C:, D:]".into(),
            MapColorScheme::ClassicWiz,
        );
        assert_eq!(merged.root_size(SizeMode::Physical), 12_288);
        assert_eq!(merged.scanned_files, 2);
        assert_eq!(merged.node_children(0).len(), 2);
        assert_eq!(merged.ext_stats.len(), 2);
        assert_ne!(merged.ext_stats[0].color, merged.ext_stats[1].color);
    }

    #[test]
    fn multi_drive_merge_produces_valid_real_paths() {
        let make_part = |root: &str, fname: &str, bytes: u64| {
            let mut pool = StringPool::default();
            let (roff, rlen) = pool.push(root);
            let (foff, flen) = pool.push(fname);
            let mut ext = ExtRegistry::default();
            let eid = ext.intern(fname);
            ext.add_file(eid, bytes, bytes);
            let mut s = ScanSnapshot {
                target_label: root.to_string(),
                root_path: format!("{root}\\"),
                scan_engine: ScanEngine::NtfsMft,
                is_complete: true,
                is_cancelled: false,
                error: None,
                elapsed_ms: 1,
                scanned_files: 1,
                scanned_dirs: 0,
                skipped_errors: 0,
                cloud_placeholders: 0,
                hardlink_dups: 0,
                volume_total_bytes: 1000,
                volume_free_bytes: 500,
                nodes: vec![
                    FileNode {
                        parent: NO_NODE,
                        name_off: roff,
                        name_len: rlen,
                        flags: node_flags::DIR,
                        ..Default::default()
                    },
                    FileNode {
                        parent: 0,
                        name_off: foff,
                        name_len: flen,
                        ext_id: eid,
                        logical_size: bytes,
                        physical_size: bytes,
                        ..Default::default()
                    },
                ],
                children: Vec::new(),
                strings: pool,
                ext_stats: ext.stats,
                ext_order_phys: Vec::new(),
                ext_order_log: Vec::new(),
            };
            s.finalize_tree();
            s
        };

        let mut merged = merge_snapshots(
            vec![
                make_part("C:", "a.dll", 4096),
                make_part("D:", "b.mkv", 8192),
            ],
            "[C:, D:]".into(),
            MapColorScheme::ClassicWiz,
        );
        let paths: Vec<String> = (0..merged.nodes.len() as u32)
            .map(|id| merged.node_path(id))
            .collect();
        assert!(paths.iter().any(|p| p == "C:\\a.dll"), "paths: {paths:?}");
        assert!(paths.iter().any(|p| p == "D:\\b.mkv"), "paths: {paths:?}");
        assert!(!paths.iter().any(|p| p.contains("[C:, D:]\\C:")), "bad virtual prefix: {paths:?}");

        let a_id = (0..merged.nodes.len() as u32)
            .find(|&id| merged.node_path(id) == "C:\\a.dll")
            .unwrap();
        merged.zero_out_subtree(a_id);
        assert_eq!(merged.root_size(SizeMode::Physical), 8192);
    }

    #[test]
    fn recycle_bin_preserves_volume_free_space_while_permanent_delete_frees_it() {
        let mut pool = StringPool::default();
        let (r_off, r_len) = pool.push("C:");
        let (rb_off, rb_len) = pool.push("$RECYCLE.BIN");
        let (f1_off, f1_len) = pool.push("movie.mkv");
        let (f2_off, f2_len) = pool.push("dump.tmp");
        let (f3_off, f3_len) = pool.push("locked.bin");
        let (f4_off, f4_len) = pool.push("ghost.dat");
        let (f5_off, f5_len) = pool.push("moved.zip");

        let mut ext = ExtRegistry::default();
        let e_mkv = ext.intern("movie.mkv");
        let e_tmp = ext.intern("dump.tmp");
        let e_bin = ext.intern("locked.bin");
        let e_dat = ext.intern("ghost.dat");
        let e_zip = ext.intern("moved.zip");
        ext.add_file(e_mkv, 1000, 900);
        ext.add_file(e_tmp, 2000, 1800);
        ext.add_file(e_bin, 500, 500);
        ext.add_file(e_dat, 300, 300);
        ext.add_file(e_zip, 400, 400);

        let mut snap = ScanSnapshot {
            target_label: "C:".into(),
            root_path: "C:\\".into(),
            scan_engine: ScanEngine::NtfsMft,
            is_complete: true,
            is_cancelled: false,
            error: None,
            elapsed_ms: 1,
            scanned_files: 5,
            scanned_dirs: 2,
            skipped_errors: 0,
            cloud_placeholders: 0,
            hardlink_dups: 0,
            volume_total_bytes: 100_000,
            volume_free_bytes: 50_000,
            nodes: vec![
                FileNode {
                    parent: NO_NODE,
                    name_off: r_off,
                    name_len: r_len,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: rb_off,
                    name_len: rb_len,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: f1_off,
                    name_len: f1_len,
                    ext_id: e_mkv,
                    logical_size: 900,
                    physical_size: 1000,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: f2_off,
                    name_len: f2_len,
                    ext_id: e_tmp,
                    logical_size: 1800,
                    physical_size: 2000,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: f3_off,
                    name_len: f3_len,
                    ext_id: e_bin,
                    logical_size: 500,
                    physical_size: 500,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: f4_off,
                    name_len: f4_len,
                    ext_id: e_dat,
                    logical_size: 300,
                    physical_size: 300,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: f5_off,
                    name_len: f5_len,
                    ext_id: e_zip,
                    logical_size: 400,
                    physical_size: 400,
                    ..Default::default()
                },
            ],
            children: Vec::new(),
            strings: pool,
            ext_stats: ext.stats,
            ext_order_phys: Vec::new(),
            ext_order_log: Vec::new(),
        };
        snap.finalize_tree();
        assert_eq!(snap.root_size(SizeMode::Physical), 4200);

        // 1. Recycle Bin must NOT increase volume_free_bytes and MUST credit $RECYCLE.BIN!
        snap.apply_node_state(2, FileNodeState::MovedToRecycleBin);
        assert_eq!(snap.nodes[2].state(), FileNodeState::MovedToRecycleBin);
        assert_eq!(snap.nodes[2].physical_size, 0);
        assert_eq!(snap.nodes[1].physical_size, 1000, "$RECYCLE.BIN must absorb recycled bytes");
        assert_eq!(snap.root_size(SizeMode::Physical), 4200, "volume used bytes unchanged on recycle");
        assert_eq!(snap.volume_free_bytes, 50_000, "volume_free_bytes MUST NOT rise on recycle");

        // Idempotency: re-applying does not double-subtract
        snap.apply_node_state(2, FileNodeState::MovedToRecycleBin);
        assert_eq!(snap.nodes[1].physical_size, 1000);

        // 2. Permanent delete DOES credit volume_free_bytes and reduces root total
        snap.apply_node_state(3, FileNodeState::PermanentlyDeleted);
        assert_eq!(snap.nodes[3].state(), FileNodeState::PermanentlyDeleted);
        assert_eq!(snap.volume_free_bytes, 52_000);
        assert_eq!(snap.root_size(SizeMode::Physical), 2200);

        // 3. Unconfirmed leaves sizes and free space completely intact
        snap.apply_node_state(4, FileNodeState::Unconfirmed);
        assert_eq!(snap.nodes[4].state(), FileNodeState::Unconfirmed);
        assert_eq!(snap.nodes[4].physical_size, 500);
        assert_eq!(snap.volume_free_bytes, 52_000);

        // 4. Unavailable and RemovedFromSource shrink source without crediting volume_free_bytes
        snap.apply_node_state(5, FileNodeState::Unavailable);
        assert_eq!(snap.nodes[5].state(), FileNodeState::Unavailable);
        assert_eq!(snap.nodes[5].physical_size, 0);
        assert_eq!(snap.volume_free_bytes, 52_000);

        snap.apply_node_state(6, FileNodeState::RemovedFromSource);
        assert_eq!(snap.nodes[6].state(), FileNodeState::RemovedFromSource);
        assert_eq!(snap.nodes[6].physical_size, 0);
        assert_eq!(snap.volume_free_bytes, 52_000);
        assert_eq!(snap.root_size(SizeMode::Physical), 1500); // $RECYCLE.BIN (1000) + locked.bin (500)
    }

    #[test]
    fn incremental_live_create_rename_resize_move_and_recycle() {
        let mut pool = StringPool::default();
        let (r_off, r_len) = pool.push("D:");
        let (d_off, d_len) = pool.push("Docs");
        let (rb_off, rb_len) = pool.push("$RECYCLE.BIN");
        let ext = ExtRegistry::default();
        let mut snap = ScanSnapshot {
            target_label: "D:".into(),
            root_path: "D:\\".into(),
            scan_engine: ScanEngine::NtfsMft,
            is_complete: true,
            is_cancelled: false,
            error: None,
            elapsed_ms: 1,
            scanned_files: 0,
            scanned_dirs: 2,
            skipped_errors: 0,
            cloud_placeholders: 0,
            hardlink_dups: 0,
            volume_total_bytes: 50_000,
            volume_free_bytes: 40_000,
            nodes: vec![
                FileNode {
                    parent: NO_NODE,
                    name_off: r_off,
                    name_len: r_len,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: d_off,
                    name_len: d_len,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: rb_off,
                    name_len: rb_len,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
            ],
            children: Vec::new(),
            strings: pool,
            ext_stats: ext.stats,
            ext_order_phys: Vec::new(),
            ext_order_log: Vec::new(),
        };
        snap.finalize_tree();

        // Create file under Docs
        let fid = snap
            .add_live_child(1, "draft.txt", false, 1000, 4096, 100, 42, MapColorScheme::ClassicWiz)
            .expect("created");
        assert_eq!(snap.find_node_by_rel_path(r"Docs\draft.txt"), Some(fid));
        assert_eq!(snap.root_size(SizeMode::Physical), 4096);
        assert_eq!(snap.volume_free_bytes, 35_904);

        // Resize file upward
        snap.update_live_file_size(fid, 5000, 8192, 200);
        assert_eq!(snap.root_size(SizeMode::Logical), 5000);
        assert_eq!(snap.root_size(SizeMode::Physical), 8192);
        assert_eq!(snap.volume_free_bytes, 31_808);

        // Rename file changing extension (.txt -> .md)
        snap.rename_live_node(fid, "notes.md", MapColorScheme::ClassicWiz);
        assert_eq!(snap.find_node_by_rel_path(r"Docs\notes.md"), Some(fid));
        assert_eq!(snap.find_node_by_rel_path(r"Docs\draft.txt"), None);
        let md_stat = snap.ext_stats.iter().find(|s| s.ext == "md").expect("md ext");
        assert_eq!(md_stat.physical_bytes, 8192);
        assert_eq!(md_stat.file_count, 1);

        // Move into root (D:\notes.md)
        assert!(snap.move_live_node(fid, 0, "notes.md", MapColorScheme::ClassicWiz));
        assert_eq!(snap.find_node_by_rel_path("notes.md"), Some(fid));
        assert_eq!(snap.nodes[1].physical_size, 0);
        assert_eq!(snap.root_size(SizeMode::Physical), 8192);

        // Move into $RECYCLE.BIN keeps struck-through node in place and does NOT free volume space!
        assert!(snap.move_live_node(fid, 2, "$R123.md", MapColorScheme::ClassicWiz));
        assert_eq!(snap.nodes[fid as usize].state(), FileNodeState::MovedToRecycleBin);
        assert_eq!(snap.nodes[2].physical_size, 8192);
        assert_eq!(snap.volume_free_bytes, 31_808);
    }
}
