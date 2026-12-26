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
