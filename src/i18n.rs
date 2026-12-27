use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Language {
    #[default]
    Ru,
    En,
}

impl Language {
    pub const ALL: [Language; 2] = [Language::Ru, Language::En];

    pub fn label(self) -> &'static str {
        match self {
            Language::Ru => "Русский",
            Language::En => "English",
        }
    }
}

pub fn tr(lang: Language, ru: &'static str, en: &'static str) -> &'static str {
    match lang {
        Language::Ru => ru,
        Language::En => en,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SizeUnit {
    #[default]
    Dynamic,
    Bytes,
    Kilobytes,
    Megabytes,
    Gigabytes,
    Terabytes,
}

impl SizeUnit {
    pub const ALL: [SizeUnit; 6] = [
        SizeUnit::Dynamic,
        SizeUnit::Bytes,
        SizeUnit::Kilobytes,
        SizeUnit::Megabytes,
        SizeUnit::Gigabytes,
        SizeUnit::Terabytes,
    ];

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (SizeUnit::Dynamic, Language::Ru) => "Динамические значения",
            (SizeUnit::Dynamic, Language::En) => "Dynamic values",
            (SizeUnit::Bytes, Language::Ru) => "Значения — в байтах",
            (SizeUnit::Bytes, Language::En) => "Values in bytes",
            (SizeUnit::Kilobytes, Language::Ru) => "Значения — в килобайтах",
            (SizeUnit::Kilobytes, Language::En) => "Values in KB",
            (SizeUnit::Megabytes, Language::Ru) => "Значения — в мегабайтах",
            (SizeUnit::Megabytes, Language::En) => "Values in MB",
            (SizeUnit::Gigabytes, Language::Ru) => "Значения — в гигабайтах",
            (SizeUnit::Gigabytes, Language::En) => "Values in GB",
            (SizeUnit::Terabytes, Language::Ru) => "Значения — в терабайтах",
            (SizeUnit::Terabytes, Language::En) => "Values in TB",
        }
    }
}

fn format_grouped_u64(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

pub fn format_size_unit(bytes: u64, unit: SizeUnit, lang: Language) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;

    let (u_b, u_kb, u_mb, u_gb, u_tb) = match lang {
        Language::Ru => ("Б", "КБ", "МБ", "ГБ", "ТБ"),
        Language::En => ("B", "KB", "MB", "GB", "TB"),
    };

    let b = bytes as f64;
    match unit {
        SizeUnit::Dynamic => {
            if bytes == 0 {
                "0".to_string()
            } else if bytes < 1024 {
                format!("{bytes} {u_b}")
            } else if b < MB {
                format!("{:.1} {u_kb}", b / KB)
            } else if b < GB {
                format!("{:.1} {u_mb}", b / MB)
            } else if b < TB {
                format!("{:.2} {u_gb}", b / GB)
            } else {
                format!("{:.2} {u_tb}", b / TB)
            }
        }
        SizeUnit::Bytes => format!("{} {u_b}", format_grouped_u64(bytes)),
        SizeUnit::Kilobytes => format!("{:.1} {u_kb}", b / KB),
        SizeUnit::Megabytes => format!("{:.1} {u_mb}", b / MB),
        SizeUnit::Gigabytes => format!("{:.2} {u_gb}", b / GB),
        SizeUnit::Terabytes => format!("{:.3} {u_tb}", b / TB),
    }
}

pub fn format_bytes_lang(bytes: u64, lang: Language) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;

    let (u_b, u_kb, u_mb, u_gb) = match lang {
        Language::Ru => ("Б", "КБ", "МБ", "ГБ"),
        Language::En => ("B", "KB", "MB", "GB"),
    };

    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} {u_b}")
    } else if b < MB {
        format!("{:.1} {u_kb}", b / KB)
    } else if b < GB {
        format!("{:.1} {u_mb}", b / MB)
    } else {
        format!("{:.2} {u_gb}", b / GB)
    }
}
