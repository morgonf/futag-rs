use std::path::PathBuf;

#[derive(Debug)]
pub enum Error {
    InvalidPath(String),
    InvalidConfig(String),
    Build(String),
    Generation(String),
    Analysis(String),
    Io(std::io::Error),
    Json(serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn analysis_path(path: PathBuf) -> Self {
        Self::InvalidPath(format!(
            "-- [Futag]: Incorrect path to analysis result file: {}",
            path.display()
        ))
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath(message)
            | Self::InvalidConfig(message)
            | Self::Build(message)
            | Self::Generation(message)
            | Self::Analysis(message) => f.write_str(message),
            Self::Io(error) => write!(f, "{error}"),
            Self::Json(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl From<regex::Error> for Error {
    fn from(error: regex::Error) -> Self {
        Self::Generation(error.to_string())
    }
}
