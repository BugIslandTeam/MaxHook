use hpac_packets::ClassSnapshot;
use hpac_packets::common::ClassSource;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClassFilter {
    prefixes: Vec<String>,
}

#[inline]
const fn normalize_sep(byte: u8) -> u8 {
    if byte == b'/' { b'.' } else { byte }
}

fn starts_with_normalized_prefix(class_name: &str, prefix: &str) -> bool {
    let name = class_name.trim().as_bytes();
    let pref = prefix.as_bytes();
    name.len() >= pref.len() && name.iter().zip(pref).all(|(&n, &p)| normalize_sep(n) == p)
}

impl ClassFilter {
    #[must_use]
    pub fn from_value(value: &serde_json::Value) -> Self {
        let prefixes = match value {
            serde_json::Value::Array(items) => items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(Self::normalize)
                .filter(|s| !s.is_empty())
                .collect(),
            serde_json::Value::String(s) => {
                if let Ok(parsed @ serde_json::Value::Array(_)) = serde_json::from_str(s) {
                    return Self::from_value(&parsed);
                }

                s.split([',', '\n', ';'])
                    .map(Self::normalize)
                    .filter(|p| !p.is_empty())
                    .collect()
            }
            _ => Vec::new(),
        };

        Self { prefixes }
    }

    #[must_use]
    pub fn prefixes(&self) -> &[String] {
        &self.prefixes
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }

    #[must_use]
    pub fn matches(&self, class_name: &str) -> bool {
        self.prefixes
            .iter()
            .any(|prefix| starts_with_normalized_prefix(class_name, prefix))
    }

    #[must_use]
    pub fn filter_snapshot(&self, snapshot: &ClassSnapshot) -> ClassSnapshot {
        if self.prefixes.is_empty() {
            return snapshot.clone();
        }

        let sources = snapshot
            .sources
            .iter()
            .filter_map(|src| {
                let classes: Vec<String> = src
                    .classes
                    .iter()
                    .filter(|c| self.matches(c))
                    .cloned()
                    .collect();
                (!classes.is_empty()).then(|| ClassSource {
                    loader: src.loader.clone(),
                    name: src.name.clone(),
                    origin: src.origin.clone(),
                    classes,
                })
            })
            .collect();
        ClassSnapshot::new(
            snapshot.schema_version,
            snapshot.thread_id,
            snapshot.tick,
            sources,
        )
    }

    fn normalize(raw: &str) -> String {
        raw.trim().replace('/', ".")
    }
}
