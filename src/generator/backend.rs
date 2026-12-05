use super::{CompileCommand, EnumRecord, GenResult, GenTypeInfo, Generator, GeneratorBackend};

impl Generator {
    pub(super) fn gen_strsize(
        &self,
        param_name: &str,
        param_type: &str,
        size_index: usize,
        array_name: &str,
    ) -> GenResult {
        match self.backend {
            GeneratorBackend::Memcpy | GeneratorBackend::Natch => {
                Self::gen_strsize_memcpy(param_name, param_type, size_index, array_name)
            }
            GeneratorBackend::FuzzDataProvider | GeneratorBackend::BlobStamper => {
                GenResult::lines(Self::size_param_lines(
                    param_name,
                    param_type,
                    &format!("{}.length()", self.last_string_name),
                ))
            }
        }
    }

    pub(super) fn gen_builtin(&self, param_name: &str, info: &GenTypeInfo) -> GenResult {
        match self.backend {
            GeneratorBackend::Memcpy => Self::gen_builtin_memcpy(param_name, info),
            GeneratorBackend::Natch => {
                let type_name = info.type_name.replace("(anonymous namespace)::", "");
                GenResult {
                    gen_lines: vec![
                        "//GEN_BUILTIN\n".to_owned(),
                        format!("if (Fuzz_Size_remain < sizeof({type_name})  return 0;\n"),
                        format!("Fuzz_Size_remain = Fuzz_Size_remain - sizeof({type_name});\n"),
                        format!("{type_name} {param_name};\n"),
                        format!("memcpy(&{param_name}, futag_pos, sizeof({type_name}));\n"),
                        format!("futag_pos += sizeof({type_name});\n"),
                    ],
                    gen_free: Vec::new(),
                    buffer_size: vec![format!("sizeof({type_name})")],
                }
            }
            GeneratorBackend::FuzzDataProvider | GeneratorBackend::BlobStamper => {
                let type_name = info.type_name.replace("(anonymous namespace)::", "");
                let method = if matches!(type_name.as_str(), "double" | "float") {
                    "ConsumeFloatingPoint"
                } else {
                    "ConsumeIntegral"
                };
                GenResult::lines(vec![
                    "//GEN_BUILTIN\n".to_owned(),
                    format!("auto {param_name} = provider.{method}<{type_name}>();\n"),
                ])
            }
        }
    }

    pub(super) fn gen_cstring(
        &mut self,
        param_name: &str,
        info: &GenTypeInfo,
        size_index: usize,
    ) -> GenResult {
        match self.backend {
            GeneratorBackend::Memcpy => Self::gen_cstring_memcpy(param_name, info, size_index),
            GeneratorBackend::Natch => {
                let reference = if info.local_qualifier.is_empty() {
                    param_name.to_owned()
                } else {
                    format!("r{param_name}")
                };
                let mut lines = vec![
                    "//GEN_CSTRING1\n".to_owned(),
                    "//Read length of str\n".to_owned(),
                    "if (Fuzz_Size_remain < sizeof(int))  return 0;\n".to_owned(),
                    "Fuzz_Size_remain -= sizeof(int);\n".to_owned(),
                    "int futag_str_size;\nmemcpy(&futag_str_size, futag_pos, sizeof(int));\n"
                        .to_owned(),
                    "futag_pos += sizeof(int);\n".to_owned(),
                    "if (Fuzz_Size_remain < (size_t)futag_str_size)  return 0;\n".to_owned(),
                    "Fuzz_Size_remain = Fuzz_Size_remain - (size_t)futag_str_size;\n".to_owned(),
                    format!(
                        "{} {} = ({}) malloc((futag_str_size + 1)* sizeof(char));\n",
                        info.base_type_name, reference, info.base_type_name
                    ),
                    format!("memset({reference}, 0, futag_str_size + 1);\n"),
                    format!("memcpy({reference}, futag_pos, futag_str_size);\n"),
                    "futag_pos += futag_str_size;\n".to_owned(),
                ];
                if !info.local_qualifier.is_empty() {
                    lines.push(format!("{} {param_name} = {reference};\n", info.type_name));
                }
                GenResult {
                    gen_lines: lines,
                    gen_free: vec![
                        format!("if ({reference}) {{\n"),
                        format!("    free({reference});\n"),
                        format!("    {reference} = NULL;\n"),
                        "}\n".to_owned(),
                    ],
                    buffer_size: Vec::new(),
                }
            }
            GeneratorBackend::FuzzDataProvider | GeneratorBackend::BlobStamper => {
                let mut lines = vec![
                    "//GEN_CSTRING\n".to_owned(),
                    format!(
                        "std::string  {param_name}_fdp = provider.ConsumeRandomLengthString();\n"
                    ),
                ];
                let normalized = info.type_name.replace(' ', "");
                if normalized.starts_with("const") || normalized.contains("const*") {
                    lines.push(format!(
                        "{} {param_name} = reinterpret_cast<{}>({param_name}_fdp.c_str());\n",
                        info.type_name, info.type_name
                    ));
                } else {
                    lines.extend(vec![
                        format!(
                            "std::vector<char> {param_name}_buf({param_name}_fdp.begin(), {param_name}_fdp.end());\n"
                        ),
                        format!("{param_name}_buf.push_back('\\0');\n"),
                        format!(
                            "{} {param_name} = reinterpret_cast<{}>({param_name}_buf.data());\n",
                            info.type_name, info.type_name
                        ),
                    ]);
                }
                self.last_string_name = format!("{param_name}_fdp");
                GenResult::lines(lines)
            }
        }
    }

    pub(super) fn gen_wstring(
        &self,
        param_name: &str,
        info: &GenTypeInfo,
        size_index: usize,
    ) -> GenResult {
        match self.backend {
            GeneratorBackend::Memcpy => Self::gen_wstring_memcpy(param_name, info, size_index),
            GeneratorBackend::Natch => {
                let reference = if info.local_qualifier.is_empty() {
                    param_name.to_owned()
                } else {
                    format!("r{param_name}")
                };
                let mut lines = vec![
                    "//GEN_WSTRING\n".to_owned(),
                    "//Read length of str\n".to_owned(),
                    "if (Fuzz_Size_remain < sizeof(int))  return 0;\n".to_owned(),
                    "Fuzz_Size_remain -= sizeof(int);\n".to_owned(),
                    "int futag_str_size;\nmemcpy(&futag_str_size, futag_pos, sizeof(int));\n"
                        .to_owned(),
                    "futag_pos += sizeof(int);\n".to_owned(),
                    "if (Fuzz_Size_remain < (size_t)futag_str_size)  return 0;\n".to_owned(),
                    "Fuzz_Size_remain = Fuzz_Size_remain - (size_t)futag_str_size;\n".to_owned(),
                    format!(
                        "{} {} = ({}) malloc(futag_str_size + sizeof(wchar_t));\n",
                        info.base_type_name, reference, info.base_type_name
                    ),
                    format!(
                        "memset({reference}, 0, (int)((futag_str_size + sizeof(wchar_t))/4));\n"
                    ),
                    format!("memcpy({reference}, futag_pos, futag_str_size);\n"),
                    "futag_pos += futag_str_size;\n".to_owned(),
                ];
                if !info.local_qualifier.is_empty() {
                    lines.push(format!("{} {param_name} = {reference};\n", info.type_name));
                }
                GenResult {
                    gen_lines: lines,
                    gen_free: vec![
                        format!("if ({reference}) {{\n"),
                        format!("    free({reference});\n"),
                        format!("    {reference} = NULL;\n"),
                        "}\n".to_owned(),
                    ],
                    buffer_size: Vec::new(),
                }
            }
            GeneratorBackend::FuzzDataProvider | GeneratorBackend::BlobStamper => {
                let reference = if info.local_qualifier.is_empty() {
                    param_name.to_owned()
                } else {
                    format!("r{param_name}")
                };
                GenResult {
                    gen_lines: vec![
                        "//GEN_WSTRING\n".to_owned(),
                        format!(
                            "std::string  {param_name}_fdp = provider.ConsumeRandomLengthString();\n"
                        ),
                        format!(
                            "std::wstring widestr_{param_name} = std::wstring({param_name}_fdp.begin(), {param_name}_fdp.end());\n"
                        ),
                        format!(
                            "{} {param_name} = widestr_{param_name}.c_str();\n",
                            info.type_name
                        ),
                    ],
                    gen_free: vec![
                        format!("if ({reference}) {{\n"),
                        format!("    free({reference});\n"),
                        format!("    {reference} = NULL;\n"),
                        "}\n".to_owned(),
                    ],
                    buffer_size: Vec::new(),
                }
            }
        }
    }

    pub(super) fn gen_cxxstring(
        &self,
        param_name: &str,
        info: &GenTypeInfo,
        size_index: usize,
    ) -> GenResult {
        match self.backend {
            GeneratorBackend::Memcpy => Self::gen_cxxstring_memcpy(param_name, info, size_index),
            GeneratorBackend::Natch => GenResult::lines(vec![
                "//Read length of str\n".to_owned(),
                "if (Fuzz_Size_remain < sizeof(int))  return 0;\n".to_owned(),
                "Fuzz_Size_remain -= sizeof(int);\n".to_owned(),
                "int futag_str_size;\nmemcpy(&futag_str_size, futag_pos, sizeof(int));\n"
                    .to_owned(),
                "futag_pos += sizeof(int);\n".to_owned(),
                "if (Fuzz_Size_remain < (size_t)futag_str_size)  return 0;\n".to_owned(),
                "Fuzz_Size_remain = Fuzz_Size_remain - (size_t)futag_str_size;\n".to_owned(),
                format!(
                    "{} {param_name}(futag_pos, futag_str_size); \n",
                    info.type_name
                ),
                "futag_pos += futag_str_size;\n".to_owned(),
            ]),
            GeneratorBackend::FuzzDataProvider | GeneratorBackend::BlobStamper => {
                GenResult::lines(vec![
                    "//GEN_CXXSTRING\n".to_owned(),
                    format!(
                        "std::string  {param_name}_fdp = provider.ConsumeRandomLengthString();\n"
                    ),
                ])
            }
        }
    }

    pub(super) fn gen_enum(
        &self,
        record: &EnumRecord,
        param_name: &str,
        info: &GenTypeInfo,
        compiler: &CompileCommand,
    ) -> GenResult {
        match self.backend {
            GeneratorBackend::Memcpy | GeneratorBackend::Natch => {
                Self::gen_enum_memcpy(record, param_name, info, compiler)
            }
            GeneratorBackend::FuzzDataProvider | GeneratorBackend::BlobStamper => {
                let template_type = info
                    .type_name
                    .strip_prefix("enum ")
                    .unwrap_or(&info.type_name)
                    .trim();
                let values = record
                    .enum_values
                    .iter()
                    .map(|value| value.field_name.clone())
                    .collect::<Vec<_>>()
                    .join(", ");
                GenResult {
                    gen_lines: vec![
                        "//GEN_ENUM\n".to_owned(),
                        format!(
                            "{} {param_name} = provider.PickValueInArray<{template_type}>({{{values}}});\n",
                            info.type_name
                        ),
                    ],
                    gen_free: Vec::new(),
                    buffer_size: vec!["sizeof(unsigned int)".to_owned()],
                }
            }
        }
    }

    pub(super) fn gen_input_file_fdp(&mut self, param_name: &str, info: &GenTypeInfo) -> GenResult {
        self.add_headers(vec!["<unistd.h>".to_owned()]);
        let index = self.state.file_idx - 1;
        let cleanup = self.early_exit_free();
        let mut lines = vec![
            "//GEN_INPUT_FILE\n".to_owned(),
            format!(
                "std::string {param_name}_content = provider.ConsumeRandomLengthString();\n"
            ),
            format!("char {param_name}_path[64];\n"),
            format!(
                "snprintf({param_name}_path, sizeof({param_name}_path), \"futag_input_file_%ld_{index}\", (long)getpid());\n"
            ),
            format!("FILE * fp_{index} = fopen({param_name}_path, \"wb\");\n"),
            format!("if (fp_{index} == NULL) {{\n"),
        ];
        lines.extend(cleanup);
        lines.extend(vec![
            "    return 0;\n".to_owned(),
            "}\n".to_owned(),
            format!(
                "fwrite({param_name}_content.data(), 1, {param_name}_content.size(), fp_{index});\n"
            ),
            format!("fclose(fp_{index});\n"),
            format!("{} {param_name} = {param_name}_path;\n", info.type_name),
        ]);
        GenResult {
            gen_lines: lines,
            gen_free: vec![format!("remove({param_name}_path);\n")],
            buffer_size: Vec::new(),
        }
    }

    pub(super) fn gen_file_descriptor_fdp(
        &mut self,
        param_name: &str,
        info: &GenTypeInfo,
    ) -> GenResult {
        self.add_headers(vec!["<fcntl.h>".to_owned(), "<unistd.h>".to_owned()]);
        let index = self.state.file_idx - 1;
        let cleanup = self.early_exit_free();
        let mut lines = vec![
            "//GEN_FILE_DESCRIPTOR\n".to_owned(),
            format!(
                "std::string {param_name}_content = provider.ConsumeRandomLengthString();\n"
            ),
            format!("char {param_name}_path[64];\n"),
            format!(
                "snprintf({param_name}_path, sizeof({param_name}_path), \"futag_input_file_%ld_{index}\", (long)getpid());\n"
            ),
            format!("FILE * fp_{index} = fopen({param_name}_path, \"wb\");\n"),
            format!("if (fp_{index} == NULL) {{\n"),
        ];
        lines.extend(cleanup);
        lines.extend(vec![
            "    return 0;\n".to_owned(),
            "}\n".to_owned(),
            format!(
                "fwrite({param_name}_content.data(), 1, {param_name}_content.size(), fp_{index});\n"
            ),
            format!("fclose(fp_{index});\n"),
            format!(
                "{} {param_name} = open({param_name}_path, O_RDWR);\n",
                info.type_name
            ),
        ]);
        GenResult {
            gen_lines: lines,
            gen_free: vec![
                format!("close({param_name});\n"),
                format!("remove({param_name}_path);\n"),
            ],
            buffer_size: Vec::new(),
        }
    }
}
