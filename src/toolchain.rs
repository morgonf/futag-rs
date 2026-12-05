use crate::{Error, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetType {
    LibFuzzer,
    AflPlusPlus,
}

impl FromStr for TargetType {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "libfuzzer" => Ok(Self::LibFuzzer),
            "aflplusplus" => Ok(Self::AflPlusPlus),
            _ => Err(Error::InvalidConfig(format!(
                "-- [Futag] Error: Unknown type of fuzz-driver for generating: {value}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ToolchainConfig {
    pub clang: Option<PathBuf>,
    pub clangpp: Option<PathBuf>,
    pub llvm_config: Option<PathBuf>,
    pub scan_build: Option<PathBuf>,
    pub llvm_profdata: Option<PathBuf>,
    pub llvm_cov: Option<PathBuf>,
    pub llvm_symbolizer: Option<PathBuf>,
    pub intercept_build: Option<PathBuf>,
    pub afl_clang_fast: Option<PathBuf>,
    pub afl_clang_fastpp: Option<PathBuf>,
    pub svres_template: Option<PathBuf>,
}

impl ToolchainConfig {
    pub fn from_futag_llvm(package: impl AsRef<Path>) -> Result<Self> {
        let package = absolute(package.as_ref())?;
        if !package.exists() || !package.join("bin/clang").exists() {
            return Err(Error::InvalidPath(format!(
                "Invalid futag-llvm path: {}",
                package.display()
            )));
        }

        let bin = package.join("bin");
        let afl = package.join("AFLplusplus/usr/local/bin");
        let svres = package.join("svres-tmpl/svres.tmpl");
        Ok(Self {
            clang: Some(bin.join("clang")),
            clangpp: Some(bin.join("clang++")),
            llvm_config: Some(bin.join("llvm-config")),
            scan_build: Some(bin.join("scan-build")),
            llvm_profdata: Some(bin.join("llvm-profdata")),
            llvm_cov: Some(bin.join("llvm-cov")),
            llvm_symbolizer: Some(bin.join("llvm-symbolizer")),
            intercept_build: Some(bin.join("intercept-build")),
            afl_clang_fast: existing(afl.join("afl-clang-fast")),
            afl_clang_fastpp: existing(afl.join("afl-clang-fast++")),
            svres_template: existing(svres),
        })
    }

    pub fn from_system(clang_path: Option<&Path>) -> Self {
        let (clang, clangpp) = match clang_path {
            Some(path) if !path.as_os_str().is_empty() => {
                let mut clangpp = path.as_os_str().to_owned();
                clangpp.push("++");
                (Some(path.to_path_buf()), Some(PathBuf::from(clangpp)))
            }
            _ => (find_executable("clang"), find_executable("clang++")),
        };

        Self {
            clang,
            clangpp,
            llvm_config: find_executable("llvm-config"),
            scan_build: find_executable("scan-build"),
            llvm_profdata: find_executable("llvm-profdata"),
            llvm_cov: find_executable("llvm-cov"),
            llvm_symbolizer: find_executable("llvm-symbolizer"),
            intercept_build: find_executable("intercept-build"),
            afl_clang_fast: find_executable("afl-clang-fast"),
            afl_clang_fastpp: find_executable("afl-clang-fast++"),
            svres_template: None,
        }
    }

    pub fn for_generation_only() -> Self {
        Self::default()
    }

    pub fn require_compiler(&self, target_type: TargetType) -> Result<()> {
        let compiler = match target_type {
            TargetType::LibFuzzer => &self.clang,
            TargetType::AflPlusPlus => &self.afl_clang_fast,
        };
        match compiler {
            Some(path) if path.exists() => Ok(()),
            _ => {
                let name = match target_type {
                    TargetType::LibFuzzer => "clang compiler",
                    TargetType::AflPlusPlus => "afl-clang-fast",
                };
                Err(Error::InvalidPath(format!(
                    "{name} not found in toolchain config"
                )))
            }
        }
    }

    pub fn require_scan_build(&self) -> Result<()> {
        match &self.scan_build {
            Some(path) if path.exists() => Ok(()),
            _ => Err(Error::InvalidPath(
                "scan-build not found in toolchain config".to_owned(),
            )),
        }
    }
}

fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn existing(path: PathBuf) -> Option<PathBuf> {
    path.exists().then_some(path)
}

fn find_executable(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|candidate| is_executable(candidate))
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    path.metadata()
        .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fake_toolchain(root: &Path) -> PathBuf {
        let package = root.join("futag-llvm");
        let bin = package.join("bin");
        fs::create_dir_all(&bin).unwrap();
        for tool in [
            "clang",
            "clang++",
            "llvm-config",
            "scan-build",
            "intercept-build",
            "llvm-profdata",
            "llvm-cov",
            "llvm-symbolizer",
        ] {
            fs::write(bin.join(tool), "").unwrap();
        }
        package
    }

    #[test]
    fn reads_futag_llvm_and_omits_missing_optional_tools() {
        let temp = tempfile::tempdir().unwrap();
        let package = fake_toolchain(temp.path());
        let config = ToolchainConfig::from_futag_llvm(&package).unwrap();

        assert_eq!(config.clang, Some(package.join("bin/clang")));
        assert_eq!(config.clangpp, Some(package.join("bin/clang++")));
        assert_eq!(config.afl_clang_fast, None);
        assert_eq!(config.svres_template, None);
        config.require_compiler(TargetType::LibFuzzer).unwrap();
        config.require_scan_build().unwrap();
    }

    #[test]
    fn rejects_missing_clang() {
        let temp = tempfile::tempdir().unwrap();
        let error = ToolchainConfig::from_futag_llvm(temp.path()).unwrap_err();
        assert!(matches!(error, Error::InvalidPath(_)));
    }

    #[test]
    fn generation_only_has_no_tools() {
        let config = ToolchainConfig::for_generation_only();
        assert_eq!(config, ToolchainConfig::default());
        assert!(config.require_compiler(TargetType::LibFuzzer).is_err());
        assert!(config.require_compiler(TargetType::AflPlusPlus).is_err());
        assert!(config.require_scan_build().is_err());
    }

    #[test]
    fn explicit_system_clang_keeps_python_path_convention() {
        let temp = tempfile::tempdir().unwrap();
        let clang = temp.path().join("my-clang");
        fs::write(&clang, "").unwrap();
        let config = ToolchainConfig::from_system(Some(&clang));
        assert_eq!(config.clang, Some(clang.clone()));
        assert_eq!(
            config.clangpp,
            Some(PathBuf::from(format!("{}++", clang.display())))
        );
    }
}
