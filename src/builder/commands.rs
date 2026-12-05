use super::*;

impl Builder {
    pub fn auto_build(&mut self) -> Result<bool> {
        if self.library_root.join("configure").exists() {
            return self.build_configure();
        }
        if self.library_root.join("CMakeLists.txt").exists() {
            return self.build_cmake();
        }
        if self.library_root.join("Makefile").exists() {
            return self.build_makefile();
        }
        if self.library_root.join("meson.build").exists() {
            return self.build_meson();
        }
        Ok(false)
    }

    pub fn build_meson(&mut self) -> Result<bool> {
        self.build_status.clear();
        self.ensure_separate_build_dir()?;
        let environment = self.environment(false);
        let scan = self.toolchain.scan_build.clone();
        let scan = required_path(scan, "scan-build")?;
        let mut configure = vec![
            scan,
            "meson".to_owned(),
            format!("--prefix={}", self.install_path.display()),
            self.build_path.to_string_lossy().into_owned(),
        ];
        configure.extend(self.extra_params());
        self.step(
            "configure",
            &configure,
            &self.library_root.clone(),
            &environment,
            true,
        )?;
        let configs = vec![format!(
            "{FUTAG_ANALYZER_CHECKER}:report_dir={}",
            self.analysis_path.display()
        )];
        let mut analysis = self.scan_build_args(Some(FUTAG_ANALYZER_CHECKER), &configs)?;
        analysis.push("ninja".to_owned());
        analysis.extend(self.jobs());
        self.step(
            "analysis",
            &analysis,
            &self.build_path.clone(),
            &environment,
            true,
        )?;
        self.step(
            "install",
            &["ninja".to_owned(), "install".to_owned()],
            &self.build_path.clone(),
            &environment,
            false,
        )?;
        self.finish_build()
    }

    pub fn build_cmake(&mut self) -> Result<bool> {
        self.build_status.clear();
        self.ensure_separate_build_dir()?;
        let environment = self.environment(false);
        let llvm_config = required_path(self.toolchain.llvm_config.clone(), "llvm-config")?;
        let mut configure = self.scan_build_args(None, &[])?;
        configure.extend([
            "cmake".to_owned(),
            format!("-DLLVM_CONFIG_PATH={llvm_config}"),
            format!("-DCMAKE_INSTALL_PREFIX={}", self.install_path.display()),
            "-DCMAKE_EXPORT_COMPILE_COMMANDS=1".to_owned(),
            format!("-B{}", self.build_path.display()),
            format!("-S{}", self.library_root.display()),
        ]);
        configure.extend(self.extra_params());
        self.step(
            "configure",
            &configure,
            &self.library_root.clone(),
            &environment,
            true,
        )?;

        let configs = vec![format!(
            "{FUTAG_ANALYZER_CHECKER}:report_dir={}",
            self.analysis_path.display()
        )];
        let mut analysis = self.scan_build_args(Some(FUTAG_ANALYZER_CHECKER), &configs)?;
        analysis.push("make".to_owned());
        analysis.extend(self.jobs());
        self.step(
            "analysis",
            &analysis,
            &self.build_path.clone(),
            &environment,
            true,
        )?;

        clean_directory(&self.library_root.clone(), &self.build_path.clone())?;
        fs::create_dir_all(self.build_path.clone())?;
        let clang = required_path(self.toolchain.clang.clone(), "clang")?;
        let clangpp = required_path(self.toolchain.clangpp.clone(), "clang++")?;
        let mut configure = vec![
            "cmake".to_owned(),
            format!("-DLLVM_CONFIG_PATH={llvm_config}"),
            format!("-DCMAKE_INSTALL_PREFIX={}", self.install_path.display()),
            format!("-DCMAKE_CXX_FLAGS='{}'", self.flags),
            format!("-DCMAKE_CXX_COMPILER={clangpp}"),
            format!("-DCMAKE_C_COMPILER={clang}"),
            format!("-DCMAKE_C_FLAGS='{}'", self.flags),
            format!("-B{}", self.build_path.display()),
            format!("-S{}", self.library_root.display()),
            "-DCMAKE_EXPORT_COMPILE_COMMANDS=1".to_owned(),
        ];
        configure.extend(self.extra_params());
        let environment = self.environment(true);
        self.step(
            "configure",
            &configure,
            &self.build_path.clone(),
            &environment,
            true,
        )?;

        let mut build = vec!["make".to_owned()];
        build.extend(self.jobs());
        build.extend([
            format!("CC={clang}"),
            format!("CXX={clangpp}"),
            format!("CFLAGS={}", self.flags),
            format!("CPPFLAGS={}", self.flags),
            format!("CXXFLAGS={}", self.flags),
            format!("LDFLAGS={}", self.flags),
        ]);
        self.step(
            "build",
            &build,
            &self.build_path.clone(),
            &environment,
            false,
        )?;
        self.step(
            "install",
            &["make".to_owned(), "install".to_owned()],
            &self.build_path.clone(),
            &environment,
            false,
        )?;
        self.finish_build()
    }

    pub fn build_configure(&mut self) -> Result<bool> {
        self.build_status.clear();
        let environment = self.environment(false);
        let configure_path = self.library_root.join("configure");
        let mut configure = self.scan_build_args(None, &[])?;
        configure.extend([
            configure_path.to_string_lossy().into_owned(),
            format!("--prefix={}", self.install_path.display()),
        ]);
        configure.extend(self.extra_params());
        self.step(
            "configure",
            &configure,
            &self.build_path.clone(),
            &environment,
            true,
        )?;
        let configs = vec![format!(
            "{FUTAG_ANALYZER_CHECKER}:report_dir={}",
            self.analysis_path.display()
        )];
        let mut analysis = self.scan_build_args(Some(FUTAG_ANALYZER_CHECKER), &configs)?;
        analysis.push("make".to_owned());
        analysis.extend(self.jobs());
        self.step(
            "analysis",
            &analysis,
            &self.build_path.clone(),
            &environment,
            true,
        )?;

        if self.intercept {
            let _ = run_process(
                &["make".to_owned(), "clean".to_owned()],
                &self.build_path.clone(),
                &[],
            );
            let _ = run_process(
                &["make".to_owned(), "distclean".to_owned()],
                &self.build_path.clone(),
                &[],
            );
            let mut environment = self.environment(true);
            environment.push((
                "LLVM_CONFIG".to_owned(),
                required_path(self.toolchain.llvm_config.clone(), "llvm-config")?,
            ));
            let mut configure = vec![
                configure_path.to_string_lossy().into_owned(),
                format!("--prefix={}", self.install_path.display()),
            ];
            configure.extend(self.extra_params());
            self.step(
                "configure",
                &configure,
                &self.build_path.clone(),
                &environment,
                true,
            )?;
            let intercept =
                required_path(self.toolchain.intercept_build.clone(), "intercept-build")?;
            let mut build = vec![intercept, "make".to_owned()];
            build.extend(self.jobs());
            self.step(
                "build",
                &build,
                &self.build_path.clone(),
                &environment,
                true,
            )?;
        }
        self.step(
            "install",
            &["make".to_owned(), "install".to_owned()],
            &self.build_path.clone(),
            &environment,
            false,
        )?;
        self.finish_build()
    }

    pub fn build_makefile(&mut self) -> Result<bool> {
        self.build_status.clear();
        let configs = vec![format!(
            "{FUTAG_ANALYZER_CHECKER}:report_dir={}",
            self.analysis_path.display()
        )];
        let environment = self.environment(false);
        let mut analysis = self.scan_build_args(Some(FUTAG_ANALYZER_CHECKER), &configs)?;
        analysis.extend(["make".to_owned(), format!("-j{}", self.processes)]);
        self.step(
            "analysis",
            &analysis,
            &self.library_root.clone(),
            &environment,
            false,
        )?;
        let _ = run_process(
            &["make".to_owned(), "clean".to_owned()],
            &self.library_root.clone(),
            &[],
        );
        let mut environment = build_environment(&self.toolchain, None);
        for name in ["CFLAGS", "CPPFLAGS", "LDFLAGS"] {
            environment.push((name.to_owned(), format!("'{}'", self.flags)));
        }
        environment.push((
            "LLVM_CONFIG".to_owned(),
            required_path(self.toolchain.llvm_config.clone(), "llvm-config")?,
        ));
        let mut build = if self.intercept {
            vec![
                required_path(self.toolchain.intercept_build.clone(), "intercept-build")?,
                "make".to_owned(),
            ]
        } else {
            vec!["make".to_owned()]
        };
        build.extend(self.jobs());
        self.step(
            "build",
            &build,
            &self.library_root.clone(),
            &environment,
            false,
        )?;
        self.step(
            "install",
            &[
                "make".to_owned(),
                "install".to_owned(),
                format!("DESTDIR={}", self.install_path.display()),
            ],
            &self.library_root.clone(),
            &environment,
            false,
        )?;
        self.finish_build()
    }

    fn ensure_separate_build_dir(&self) -> Result<()> {
        let root = self.library_root.canonicalize()?;
        let build = self.build_path.canonicalize()?;
        if root == build {
            return Err(Error::InvalidConfig(
                "Please specify other directory for building with cmake.".to_owned(),
            ));
        }
        Ok(())
    }
}

impl ConsumerBuilder {
    pub fn auto_build(&mut self) -> Result<bool> {
        if self.consumer_root.join("configure").exists() {
            return self.build_configure();
        }
        if self.consumer_root.join("CMakeLists.txt").exists() {
            return self.build_cmake();
        }
        if self.consumer_root.join("Makefile").exists() {
            return self.build_makefile();
        }
        Ok(false)
    }

    pub fn build_cmake(&mut self) -> Result<bool> {
        self.build_status.clear();
        self.ensure_separate_build_dir()?;
        let environment = self.environment();
        let llvm_config = required_path(self.toolchain.llvm_config.clone(), "llvm-config")?;
        let mut configure = self.scan_build_args(None, &[])?;
        configure.extend([
            "cmake".to_owned(),
            format!("-DLLVM_CONFIG_PATH={llvm_config}"),
            "-DCMAKE_EXPORT_COMPILE_COMMANDS=1".to_owned(),
            format!("-B{}", self.build_path.display()),
            format!("-S{}", self.consumer_root.display()),
        ]);
        configure.extend(self.extra_params());
        self.step(
            "configure",
            &configure,
            &self.consumer_root.clone(),
            &environment,
            true,
        )?;
        let configs = self.consumer_configs();
        let mut analysis = self.scan_build_args(Some(FUTAG_CONSUMER_ANALYZER_CHECKER), &configs)?;
        analysis.push("make".to_owned());
        analysis.extend(self.jobs());
        self.step(
            "analysis",
            &analysis,
            &self.build_path.clone(),
            &environment,
            false,
        )?;
        self.finish_build()
    }

    pub fn build_configure(&mut self) -> Result<bool> {
        self.build_status.clear();
        let environment = self.environment();
        let configure_path = self.consumer_root.join("configure");
        let mut configure = self.scan_build_args(None, &[])?;
        configure.push(configure_path.to_string_lossy().into_owned());
        configure.extend(self.extra_params());
        self.step(
            "configure",
            &configure,
            &self.consumer_root.clone(),
            &environment,
            true,
        )?;
        let configs = self.consumer_configs();
        let mut analysis = self.scan_build_args(Some(FUTAG_CONSUMER_ANALYZER_CHECKER), &configs)?;
        analysis.push("make".to_owned());
        analysis.extend(self.jobs());
        self.step(
            "analysis",
            &analysis,
            &self.consumer_root.clone(),
            &environment,
            false,
        )?;
        self.finish_build()
    }

    pub fn build_makefile(&mut self) -> Result<bool> {
        self.build_status.clear();
        let environment = self.environment();
        let configs = self.consumer_configs();
        let mut analysis = self.scan_build_args(Some(FUTAG_CONSUMER_ANALYZER_CHECKER), &configs)?;
        analysis.extend(["make".to_owned(), format!("-j{}", self.processes)]);
        self.step(
            "analysis",
            &analysis,
            &self.consumer_root.clone(),
            &environment,
            false,
        )?;
        self.finish_build()
    }

    fn ensure_separate_build_dir(&self) -> Result<()> {
        let root = self.consumer_root.canonicalize()?;
        let build = self.build_path.canonicalize()?;
        if root == build {
            return Err(Error::InvalidConfig(
                "Please specify other directory for building with cmake.".to_owned(),
            ));
        }
        Ok(())
    }
}

fn required_path(path: Option<PathBuf>, name: &str) -> Result<String> {
    path.filter(|path| path.exists())
        .map(|path| path.to_string_lossy().into_owned())
        .ok_or_else(|| Error::InvalidPath(format!("{name} not found in toolchain config")))
}
