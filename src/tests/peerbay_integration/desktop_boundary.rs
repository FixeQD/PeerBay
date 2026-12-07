use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use syn::visit::Visit;

const ALLOWED_CORE_MODULES: &[&str] = &["api", "viewmodel"];

struct WorkspaceMetadata {
    desktop_package: Value,
    core_package_names: BTreeSet<String>,
    forbidden_crate_names: BTreeSet<String>,
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("peerbay package must live under the workspace root")
        .to_path_buf()
}

fn desktop_dir() -> PathBuf {
    workspace_root().join("crates/desktop")
}

fn cargo_binary() -> OsString {
    std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"))
}

fn load_workspace_metadata() -> WorkspaceMetadata {
    let output = Command::new(cargo_binary())
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--locked",
            "--offline",
        ])
        .current_dir(workspace_root())
        .output()
        .expect("run cargo metadata");

    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let metadata: Value =
        serde_json::from_slice(&output.stdout).expect("parse cargo metadata as JSON");
    let packages = metadata["packages"]
        .as_array()
        .expect("cargo metadata packages array");
    let workspace_members: BTreeSet<&str> = metadata["workspace_members"]
        .as_array()
        .expect("cargo metadata workspace_members array")
        .iter()
        .filter_map(Value::as_str)
        .collect();

    let mut desktop_package = None;
    let mut core_package_names = BTreeSet::new();
    let mut forbidden_crate_names = BTreeSet::new();

    for package in packages {
        let id = package["id"].as_str().expect("package id");
        if !workspace_members.contains(id) {
            continue;
        }

        let name = package["name"].as_str().expect("package name");
        if name == "peerbay-desktop" {
            desktop_package = Some(package.clone());
            continue;
        }
        if name == "peerbay" {
            continue;
        }

        core_package_names.insert(name.to_owned());
        for target in package["targets"]
            .as_array()
            .expect("package targets array")
        {
            let is_library = target["kind"]
                .as_array()
                .expect("target kind array")
                .iter()
                .filter_map(Value::as_str)
                .any(|kind| kind == "lib" || kind == "proc-macro");
            if !is_library {
                continue;
            }

            let target_name = target["name"].as_str().expect("target name");
            forbidden_crate_names.insert(target_name.replace('-', "_"));
        }
    }

    let desktop_package =
        desktop_package.expect("workspace must contain the peerbay-desktop package");
    assert!(
        packages
            .iter()
            .any(|package| package["name"].as_str() == Some("peerbay")),
        "workspace must contain the peerbay package"
    );
    assert!(
        !core_package_names.is_empty(),
        "workspace must contain core crates"
    );

    WorkspaceMetadata {
        desktop_package,
        core_package_names,
        forbidden_crate_names,
    }
}

fn rust_sources(root: &Path) -> Vec<PathBuf> {
    let mut pending = vec![root.to_path_buf()];
    let mut sources = Vec::new();

    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory)
            .unwrap_or_else(|error| panic!("read {}: {error}", directory.display()))
        {
            let entry = entry.unwrap_or_else(|error| {
                panic!("read an entry in {}: {error}", directory.display())
            });
            let path = entry.path();

            if path.is_dir() {
                if path.file_name().and_then(|name| name.to_str()) == Some("target") {
                    continue;
                }
                pending.push(path);
            } else if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
                sources.push(path);
            }
        }
    }

    sources.sort();
    sources
}

struct BoundaryChecker<'a> {
    file: PathBuf,
    forbidden_crates: &'a BTreeSet<String>,
    violations: Vec<String>,
}

impl<'a> BoundaryChecker<'a> {
    fn new(file: PathBuf, forbidden_crates: &'a BTreeSet<String>) -> Self {
        Self {
            file,
            forbidden_crates,
            violations: Vec::new(),
        }
    }

    fn record(&mut self, detail: impl Into<String>) {
        let file = self.file.display();
        self.violations.push(format!("{file}: {}", detail.into()));
    }

    fn check_segments(&mut self, segments: &[String]) {
        let Some(root) = segments.first() else {
            return;
        };

        if self.forbidden_crates.contains(root) {
            self.record(format!("imports workspace crate `{root}`"));
            return;
        }

        if root != "peerbay" {
            return;
        }

        let module = segments
            .iter()
            .skip(1)
            .find(|segment| segment.as_str() != "self");
        match module.map(String::as_str) {
            None => {}
            Some(module) if ALLOWED_CORE_MODULES.contains(&module) => {}
            Some(module) => self.record(format!(
                "imports `peerbay::{module}`; only `peerbay::api` and `peerbay::viewmodel` are allowed"
            )),
        }
    }

    fn check_use_tree(&mut self, tree: &syn::UseTree, prefix: &mut Vec<String>) {
        match tree {
            syn::UseTree::Path(path) => {
                prefix.push(path.ident.to_string());
                self.check_use_tree(&path.tree, prefix);
                prefix.pop();
            }
            syn::UseTree::Name(name) => {
                prefix.push(name.ident.to_string());
                self.check_segments(prefix);
                prefix.pop();
            }
            syn::UseTree::Rename(rename) => {
                prefix.push(rename.ident.to_string());
                let aliases_peerbay = is_peerbay_crate_root(prefix) && rename.rename != "peerbay";
                if aliases_peerbay {
                    self.record("aliases the peerbay crate");
                } else {
                    self.check_segments(prefix);
                }
                prefix.pop();
            }
            syn::UseTree::Glob(_) => {
                if is_peerbay_crate_root(prefix) {
                    self.record("globs the peerbay crate root");
                } else if !prefix.is_empty() {
                    self.check_segments(prefix);
                }
            }
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    self.check_use_tree(item, prefix);
                }
            }
        }
    }
}

fn is_peerbay_crate_root(segments: &[String]) -> bool {
    matches!(segments, [root] if root == "peerbay")
        || matches!(segments, [root, self_segment] if root == "peerbay" && self_segment == "self")
}

impl<'ast> Visit<'ast> for BoundaryChecker<'_> {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        self.check_segments(&segments);
        syn::visit::visit_path(self, path);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        let mut prefix = Vec::new();
        self.check_use_tree(&item.tree, &mut prefix);
        syn::visit::visit_item_use(self, item);
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        let name = item.ident.to_string();
        if self.forbidden_crates.contains(&name) {
            self.record(format!("externs workspace crate `{name}`"));
        } else if name == "peerbay" && item.rename.is_some() {
            self.record("aliases the peerbay crate with `extern crate`");
        }
        syn::visit::visit_item_extern_crate(self, item);
    }
}

#[test]
fn desktop_manifest_does_not_depend_on_workspace_core_crates() {
    let workspace = load_workspace_metadata();
    let dependencies = workspace.desktop_package["dependencies"]
        .as_array()
        .expect("peerbay-desktop dependencies array");

    let forbidden: Vec<String> = dependencies
        .iter()
        .filter_map(|dependency| {
            let package_name = dependency["name"].as_str()?;
            if !dependency["source"].is_null()
                || !workspace.core_package_names.contains(package_name)
            {
                return None;
            }

            let local_name = dependency["rename"].as_str().unwrap_or(package_name);
            Some(format!("{local_name} ({package_name})"))
        })
        .collect();

    assert!(
        forbidden.is_empty(),
        "crates/desktop/Cargo.toml must not depend on workspace core crates other than peerbay; found: {forbidden:?}"
    );

    let renamed_core: Vec<String> = dependencies
        .iter()
        .filter_map(|dependency| {
            let package_name = dependency["name"].as_str()?;
            if package_name != "peerbay" {
                return None;
            }

            dependency["rename"]
                .as_str()
                .map(|rename| format!("{rename} ({package_name})"))
        })
        .collect();

    assert!(
        renamed_core.is_empty(),
        "the peerbay crate must not be renamed in crates/desktop/Cargo.toml: {renamed_core:?}"
    );
}

#[test]
fn desktop_sources_only_import_api_and_viewmodel_from_core() {
    let workspace = load_workspace_metadata();
    let sources = rust_sources(&desktop_dir());
    assert!(
        !sources.is_empty(),
        "crates/desktop must contain at least one Rust source file"
    );

    let mut violations = Vec::new();
    for source_path in sources {
        let source = fs::read_to_string(&source_path)
            .unwrap_or_else(|error| panic!("read {}: {error}", source_path.display()));
        let file = syn::parse_file(&source)
            .unwrap_or_else(|error| panic!("parse {}: {error}", source_path.display()));
        let mut checker = BoundaryChecker::new(source_path, &workspace.forbidden_crate_names);
        checker.visit_file(&file);
        violations.extend(checker.violations);
    }

    assert!(
        violations.is_empty(),
        "crates/desktop must use only peerbay::api and peerbay::viewmodel from the core:\n{}",
        violations.join("\n")
    );
}

fn synthetic_forbidden_crates() -> BTreeSet<String> {
    [
        "proto",
        "transport",
        "identity",
        "framed_ipc",
        "semantic_input",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn find_boundary_violations(source: &str, forbidden_crates: &BTreeSet<String>) -> Vec<String> {
    let file = syn::parse_file(source).expect("synthetic source must parse");
    let mut checker = BoundaryChecker::new(PathBuf::from("<test>"), forbidden_crates);
    checker.visit_file(&file);
    checker.violations
}

#[test]
fn boundary_checker_allows_api_and_viewmodel_imports() {
    let source = r#"
        use peerbay::api::AppHandle;
        use peerbay::viewmodel::{AppCommand, AppViewModel};

        fn build(
            handle: peerbay::api::AppHandle,
        ) -> peerbay::viewmodel::AppViewModel {
            let _ = handle;
            todo!()
        }
    "#;

    let violations = find_boundary_violations(source, &synthetic_forbidden_crates());
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn boundary_checker_rejects_internal_core_modules() {
    let forbidden_crates = synthetic_forbidden_crates();

    for (source, expected) in [
        ("use peerbay::app::AppRuntime;", "peerbay::app"),
        ("use peerbay::{api, session};", "peerbay::session"),
        (
            "fn leak() { let _ = peerbay::storage::StorageError::default(); }",
            "peerbay::storage",
        ),
        ("use peerbay::*;", "globs the peerbay crate root"),
        ("use peerbay::{self::*};", "globs the peerbay crate root"),
        ("use peerbay as core;", "aliases the peerbay crate"),
        ("use peerbay::{self as core};", "aliases the peerbay crate"),
    ] {
        let violations = find_boundary_violations(source, &forbidden_crates);
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains(expected)),
            "expected {expected:?} for {source:?}; got {violations:?}"
        );
    }
}

#[test]
fn boundary_checker_rejects_workspace_crates() {
    let forbidden_crates = synthetic_forbidden_crates();

    for (source, expected) in [
        ("use proto::Envelope;", "proto"),
        ("use transport::Endpoint;", "transport"),
        ("use identity::DeviceIdentity;", "identity"),
        ("use framed_ipc::Frame;", "framed_ipc"),
        ("use semantic_input::InputEvent;", "semantic_input"),
        ("extern crate proto;", "proto"),
    ] {
        let violations = find_boundary_violations(source, &forbidden_crates);
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains(expected)),
            "expected {expected:?} for {source:?}; got {violations:?}"
        );
    }
}
