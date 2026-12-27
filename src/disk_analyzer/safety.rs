use crate::tweaks::RiskLevel;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathSafety {
    Safe,
    Caution {
        reason_ru: &'static str,
        reason_en: &'static str,
    },
    Blocked {
        reason_ru: &'static str,
        reason_en: &'static str,
    },
}

impl PathSafety {
    pub fn risk_level(self) -> RiskLevel {
        match self {
            PathSafety::Safe => RiskLevel::Safe,
            PathSafety::Caution { .. } => RiskLevel::Caution,
            PathSafety::Blocked { .. } => RiskLevel::Danger,
        }
    }

    #[allow(dead_code)]
    pub fn is_blocked(self) -> bool {
        matches!(self, PathSafety::Blocked { .. })
    }
}

fn strip_drive_prefix(norm: &str) -> (&str, Option<char>) {
    let bytes = norm.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = norm[2..].trim_start_matches('\\');
        (rest, Some(drive))
    } else {
        (norm.trim_start_matches('\\'), None)
    }
}

fn starts_with_segment(rel: &str, seg: &str) -> bool {
    rel == seg
        || rel
            .strip_prefix(seg)
            .is_some_and(|rest| rest.starts_with('\\'))
}

pub fn classify_path_safety(path: &str) -> PathSafety {
    let norm = path.replace('/', "\\").trim_end_matches('\\').to_lowercase();
    let (rel, _drive) = strip_drive_prefix(&norm);
    if rel.is_empty() {
        return PathSafety::Caution {
            reason_ru: "Корневой каталог диска — выбирайте конкретные папки.",
            reason_en: "Drive root directory — select specific folders instead.",
        };
    }

    const BLOCKED_ROOT_DIRS: &[(&str, &str, &str)] = &[
        (
            "windows",
            "Критическая системная папка Windows — удаление заблокировано.",
            "Critical Windows system folder — deletion is blocked.",
        ),
        (
            "boot",
            "Загрузчик Windows — удаление сломает запуск системы.",
            "Windows boot files — deleting breaks system startup.",
        ),
        (
            "recovery",
            "Раздел восстановления Windows — удаление заблокировано.",
            "Windows Recovery folder — deletion is blocked.",
        ),
        (
            "system volume information",
            "Служебная папка точек восстановления и теневых копий Windows.",
            "System Volume Information (restore points & VSS).",
        ),
        (
            "efi",
            "Загрузочный раздел EFI — удаление заблокировано.",
            "EFI boot folder — deletion is blocked.",
        ),
        (
            "$recycle.bin",
            "Системная Корзина — используйте очистку Корзины вместо удаления папки.",
            "System Recycle Bin folder — empty it safely instead of deleting.",
        ),
        (
            "$extend",
            "Метаданные файловой системы NTFS — удаление заблокировано.",
            "NTFS filesystem metadata — deletion is blocked.",
        ),
    ];
    for &(seg, ru, en) in BLOCKED_ROOT_DIRS {
        if starts_with_segment(rel, seg) {
            return PathSafety::Blocked {
                reason_ru: ru,
                reason_en: en,
            };
        }
    }

    const BLOCKED_ROOT_FILES: &[&str] = &[
        "pagefile.sys",
        "hiberfil.sys",
        "swapfile.sys",
        "bootmgr",
        "bootnxt",
        "bootsect.bak",
        "ntldr",
        "bcd",
        "$mft",
        "$mftmirr",
        "$logfile",
        "$volume",
        "$attrdef",
        "$bitmap",
        "$boot",
        "$badclus",
        "$secure",
        "$upcase",
        "$usnjrnl",
    ];
    if BLOCKED_ROOT_FILES.contains(&rel) {
        return PathSafety::Blocked {
            reason_ru: "Критический системный файл / метафайл NTFS — удаление заблокировано.",
            reason_en: "Critical OS or NTFS metadata file — deletion is blocked.",
        };
    }

    // Also guard registry hives if ever encountered via unusual paths
    if rel.contains("\\system32\\config\\") || rel.ends_with("\\ntuser.dat") {
        return PathSafety::Blocked {
            reason_ru: "Куст реестра Windows — удаление заблокировано.",
            reason_en: "Windows registry hive — deletion is blocked.",
        };
    }

    if starts_with_segment(rel, "program files") || starts_with_segment(rel, "program files (x86)") {
        return PathSafety::Caution {
            reason_ru: "Папка установленных программ — лучше удалять через вкладку «Удаление программ».",
            reason_en: "Installed programs folder — prefer using the Uninstall Apps tab.",
        };
    }
    if starts_with_segment(rel, "programdata") {
        return PathSafety::Caution {
            reason_ru: "Общие данные установленных программ — удаляйте только проверенные папки.",
            reason_en: "Shared application data — delete only verified folders.",
        };
    }
    if starts_with_segment(rel, "msocache") || starts_with_segment(rel, "perflogs") {
        return PathSafety::Caution {
            reason_ru: "Служебные данные Windows или Office — проверьте перед удалением.",
            reason_en: "Windows/Office service directory — review carefully before removing.",
        };
    }
    if starts_with_segment(rel, "users") {
        let segs: Vec<&str> = rel.split('\\').collect();
        if segs.len() >= 3 && segs[2] == "appdata" {
            return PathSafety::Caution {
                reason_ru: "Папка данных приложений AppData — может содержать настройки, сохранения игр и профили браузеров.",
                reason_en: "User AppData folder — may hold app settings, game saves, and browser profiles.",
            };
        }
        if segs.len() <= 2 {
            return PathSafety::Caution {
                reason_ru: "Папка профиля пользователя — будьте осторожны при массовом удалении.",
                reason_en: "User profile folder — be careful with bulk deletion.",
            };
        }
    }

    PathSafety::Safe
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_critical_windows_and_ntfs_paths() {
        assert!(classify_path_safety(r"C:\Windows\System32\drivers").is_blocked());
        assert!(classify_path_safety(r"C:\pagefile.sys").is_blocked());
        assert!(classify_path_safety(r"C:\hiberfil.sys").is_blocked());
        assert!(classify_path_safety(r"C:\$MFT").is_blocked());
        assert!(classify_path_safety(r"C:\Boot\BCD").is_blocked());
        assert!(classify_path_safety(r"C:\System Volume Information").is_blocked());
        assert!(classify_path_safety(r"C:\Users\trix\NTUSER.DAT").is_blocked());

        assert_eq!(
            classify_path_safety(r"C:\Program Files\7-Zip").risk_level(),
            RiskLevel::Caution
        );
        assert_eq!(
            classify_path_safety(r"C:\Users\trix\AppData\Roaming\App").risk_level(),
            RiskLevel::Caution
        );
        assert_eq!(
            classify_path_safety(r"D:\Videos\clip.mp4").risk_level(),
            RiskLevel::Safe
        );
    }
}
