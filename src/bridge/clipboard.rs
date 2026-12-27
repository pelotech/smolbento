//! The host clipboard as a sandbox reaches it through the bridge (`clipboard@1`): the media types
//! its grant admits in each direction, and where the content is.

use std::path::PathBuf;

use anyhow::{Result, bail};

use crate::config::Settings;
use crate::sandbox::Recorded;

pub const TEXT: &str = "text/plain";
pub const PNG: &str = "image/png";

/// The most a sandbox reads or writes at once. More reads as absent and isn't written, never
/// truncated (tck: clipboard@1/read-bounded, clipboard@1/write-bounded).
pub const MAX: usize = 8 << 20;

/// The media types a sandbox may read from and write to the host clipboard: each a type, a
/// `type/*` or `*/*`. An empty list admits nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grant {
    pub read: Vec<String>,
    pub write: Vec<String>,
}

impl Grant {
    /// What the sandbox's kits asked for, or every type with `clipboard.always`; nothing when
    /// `clipboard.enabled` is off. Read for each request, so a change applies to a running
    /// sandbox (tck: clipboard@1/revoked).
    pub fn new(settings: &Settings, rec: &Recorded) -> Result<Grant> {
        if !settings.bool("clipboard.enabled")? {
            return Ok(Grant::default());
        }
        if settings.bool("clipboard.always")? {
            let all = vec!["*/*".to_string()];
            return Ok(Grant {
                read: all.clone(),
                write: all,
            });
        }
        Ok(Grant {
            read: rec.clipboard_read.clone(),
            write: rec.clipboard_write.clone(),
        })
    }
}

/// The media type a client's name for it means: lowercase, without parameters, the X11 text
/// names as `text/plain` and `image/x-png` as `image/png` (tck: clipboard@1/type-aliases).
pub fn canonical(name: &str) -> String {
    let name = name.split(';').next().unwrap_or_default().trim();
    match name {
        "UTF8_STRING" | "STRING" | "TEXT" | "COMPOUND_TEXT" => TEXT.into(),
        _ if name.eq_ignore_ascii_case("image/x-png") => PNG.into(),
        _ => name.to_ascii_lowercase(),
    }
}

/// Whether `filter` admits the canonical type `ty`.
pub fn admits(filter: &[String], ty: &str) -> bool {
    let top = ty.split_once('/').map(|(top, _)| top);
    (filter.iter())
        .any(|f| f == "*/*" || f == ty || top.is_some_and(|t| f.strip_suffix("/*") == Some(t)))
}

/// A clipboard on the host, by canonical media type.
pub trait Store: Send + Sync {
    /// The types it holds now.
    fn types(&self) -> Result<Vec<&'static str>>;
    /// What it holds as `ty`; `None` when it doesn't hold that type, or holds more than [`MAX`].
    fn read(&self, ty: &str) -> Result<Option<Vec<u8>>>;
    /// Replaces everything it holds with `data` as `ty`.
    fn write(&self, ty: &str, data: &[u8]) -> Result<()>;
}

/// A directory standing in for the host clipboard (`SMOLBENTO_CLIPBOARD_DIR` at create, for
/// tests): the file `text` is its text and `image.png` its image, each read on every request.
pub struct Dir(pub PathBuf);

const FILES: [(&str, &str); 2] = [(TEXT, "text"), (PNG, "image.png")];

impl Store for Dir {
    fn types(&self) -> Result<Vec<&'static str>> {
        Ok((FILES.iter())
            .filter(|(_, file)| self.0.join(file).is_file())
            .map(|(ty, _)| *ty)
            .collect())
    }

    fn read(&self, ty: &str) -> Result<Option<Vec<u8>>> {
        let Some((_, file)) = FILES.iter().find(|(t, _)| *t == ty) else {
            return Ok(None);
        };
        let path = self.0.join(file);
        match std::fs::metadata(&path) {
            Ok(m) if m.len() > MAX as u64 => Ok(None),
            Ok(_) => Ok(Some(std::fs::read(path)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn write(&self, ty: &str, data: &[u8]) -> Result<()> {
        let Some((_, file)) = FILES.iter().find(|(t, _)| *t == ty) else {
            bail!("the clipboard doesn't take {ty}");
        };
        // By rename, so a reader sees the old content or the new, then the other type goes.
        let tmp = self.0.join(format!(".{file}.tmp"));
        std::fs::write(&tmp, data)?;
        std::fs::rename(&tmp, self.0.join(file))?;
        for (_, other) in FILES.iter().filter(|(t, _)| *t != ty) {
            match std::fs::remove_file(self.0.join(other)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(types: &[&str]) -> Vec<String> {
        types.iter().map(|t| t.to_string()).collect()
    }

    /// tck: clipboard@1/type-aliases
    #[test]
    fn a_name_means_its_canonical_type() {
        for (name, want) in [
            ("UTF8_STRING", TEXT),
            ("STRING", TEXT),
            ("TEXT", TEXT),
            ("COMPOUND_TEXT", TEXT),
            ("text/plain;charset=utf-8", TEXT),
            ("Text/Plain", TEXT),
            ("image/x-png", PNG),
            ("image/png", PNG),
            ("text/html", "text/html"),
            ("", ""),
        ] {
            assert_eq!(canonical(name), want, "{name}");
        }
    }

    /// tck: clipboard@1/read-filtered, clipboard@1/write-filtered
    #[test]
    fn a_filter_admits_its_types_only() {
        assert!(admits(&filter(&["*/*"]), PNG));
        assert!(admits(&filter(&["image/*"]), PNG));
        assert!(admits(&filter(&["text/html", PNG]), PNG));
        assert!(!admits(&filter(&["image/*"]), TEXT));
        assert!(!admits(&filter(&["text/html"]), TEXT));
        assert!(!admits(&filter(&["image/*"]), "imagex/png"));
        assert!(!admits(&[], TEXT));
        // A name that is no media type is admitted by nothing but `*/*`.
        assert!(!admits(&filter(&["text/*"]), "text"));
        assert!(!admits(&filter(&["text/html"]), "text"));
    }

    /// tck: clipboard@1/read-withheld, clipboard@1/write-refused, clipboard@1/revoked
    #[test]
    fn the_grant_is_the_kits_unless_a_setting_says_otherwise() {
        let rec = Recorded {
            clipboard_read: filter(&["image/*"]),
            ..Default::default()
        };
        let grant = |vars: &[(&str, &str)]| {
            Grant::new(&crate::testutil::test_env(vars).ctx.settings, &rec).unwrap()
        };
        assert_eq!(grant(&[]).read, filter(&["image/*"]));
        assert_eq!(grant(&[]).write, filter(&[]));
        let always = grant(&[("SMOLBENTO_CLIPBOARD_ALWAYS", "true")]);
        assert_eq!(
            (always.read, always.write),
            (filter(&["*/*"]), filter(&["*/*"]))
        );
        let off = [
            ("SMOLBENTO_CLIPBOARD_ALWAYS", "true"),
            ("SMOLBENTO_CLIPBOARD_ENABLED", "false"),
        ];
        assert_eq!(grant(&off), Grant::default());
        assert_eq!(
            Grant::new(
                &crate::testutil::test_env(&[]).ctx.settings,
                &Recorded::default()
            )
            .unwrap(),
            Grant::default()
        );
    }

    #[test]
    fn a_directory_clipboard_holds_one_type_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let clip = Dir(dir.path().into());
        assert_eq!(clip.types().unwrap(), Vec::<&str>::new());
        assert_eq!(clip.read(TEXT).unwrap(), None);
        std::fs::write(dir.path().join("text"), "héllo\n").unwrap();
        std::fs::write(dir.path().join("image.png"), [0x89, 0]).unwrap();
        assert_eq!(clip.types().unwrap(), [TEXT, PNG]);
        assert_eq!(clip.read(TEXT).unwrap().unwrap(), "héllo\n".as_bytes());
        assert_eq!(clip.read("text/html").unwrap(), None);
        // A write replaces the whole clipboard (tck: clipboard@1/text-replaced).
        clip.write(PNG, &[1, 2]).unwrap();
        assert_eq!(clip.types().unwrap(), [PNG]);
        assert_eq!(clip.read(PNG).unwrap().unwrap(), [1, 2]);
        clip.write(TEXT, b"t").unwrap();
        assert_eq!(clip.types().unwrap(), [TEXT]);
        assert!(clip.write("text/html", b"x").is_err());
        assert_eq!(clip.types().unwrap(), [TEXT]);
        // tck: clipboard@1/read-bounded
        std::fs::write(dir.path().join("text"), vec![b'x'; MAX + 1]).unwrap();
        assert_eq!(clip.read(TEXT).unwrap(), None);
    }
}
