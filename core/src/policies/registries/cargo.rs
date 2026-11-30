use super::{Pattern, Published, Registry};

pub static CARGO_INDEX: Registry = Registry {
    prefix: "/cargo/index/",
    eco: "cargo",
    osv_name: "crates.io",
    upstream: "https://index.crates.io/",
    index: true,
    normalize: None,
    patterns: &[
        // Carries no package; it exists to steer downloads at CARGO_DL, which does see the version.
        Pattern {
            re: r"^config\.json$",
            rewrite: Some(("https://static.crates.io/crates", "/cargo-dl")),
        },
        // Sparse index paths shard by name: le/ft/left-pad, 3/s/syn, 2/cc.
        Pattern { re: r"(?<name>[^/]+)$", rewrite: None },
    ],
    published: None,
};

pub static CARGO_DL: Registry = Registry {
    prefix: "/cargo-dl/",
    eco: "cargo",
    osv_name: "crates.io",
    upstream: "https://static.crates.io/crates/",
    index: false,
    normalize: None,
    patterns: &[
        // crates.io's API download redirects to the archive itself: serde/serde-1.0.200.crate.
        Pattern {
            re: r"^(?<name>[^/]+)/[^/]*?-(?<version>\d+\.\d+\.\d+[^/]*)\.crate$",
            rewrite: None,
        },
        Pattern { re: r"^(?<name>[^/]+)/(?<version>[^/]+)", rewrite: None },
    ],
    published: Some(Published {
        url: "https://crates.io/api/v1/crates/{name}/{version}",
        pointer: "/version/created_at",
        escape: None,
    }),
};

/// `cargo add` resolves versions here, named by config.json's "api" field.
pub static CRATES_API: Registry = Registry {
    prefix: "/crates-api/",
    eco: "cargo",
    osv_name: "crates.io",
    upstream: "https://crates.io/",
    index: false,
    normalize: None,
    patterns: &[],
    published: None,
};
