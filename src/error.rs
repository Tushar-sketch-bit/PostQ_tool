use thiserror::Error;

/// Process exit categories mapped by the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCategory {
    /// Input/output or CLI usage error (exit code 1).
    UsageOrIo = 1,
    /// Cryptographic or binary format error (exit code 2).
    CryptoOrFormat = 2,
}

/// Unified error type for `pqc`.
#[derive(Debug, Error)]
pub enum PqcError {
    /// Underlying filesystem or stream I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Invalid arguments, paths, password policy, or file overwrite preconditions.
    #[error("{0}")]
    Usage(String),

    /// Authentication, decryption, or integrity verification failure.
    #[error("Decryption failed: wrong key, wrong password, or damaged file.")]
    AuthenticationFailed,

    /// Invalid header, key file, or parameter format.
    #[error("Invalid format: {0}")]
    Format(String),

    /// Internal cryptographic failure, RNG failure, or counter overflow.
    #[error("Cryptographic error: {0}")]
    Crypto(String),
}

impl PqcError {
    /// Returns the exit category for this error.
    pub fn category(&self) -> ExitCategory {
        match self {
            Self::Io(_) | Self::Usage(_) => ExitCategory::UsageOrIo,
            Self::AuthenticationFailed | Self::Format(_) | Self::Crypto(_) => {
                ExitCategory::CryptoOrFormat
            }
        }
    }

    /// Returns the process exit code (`1` or `2`) for this error.
    pub fn exit_code(&self) -> i32 {
        self.category() as i32
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn authentication_failed_message_is_exact() {
        let err = PqcError::AuthenticationFailed;
        assert_eq!(
            err.to_string(),
            "Decryption failed: wrong key, wrong password, or damaged file."
        );
    }

    #[test]
    fn exit_categories_and_codes_match_contract() {
        let io_err = PqcError::from(io::Error::new(io::ErrorKind::NotFound, "missing"));
        assert_eq!(io_err.category(), ExitCategory::UsageOrIo);
        assert_eq!(io_err.exit_code(), 1);

        let usage_err = PqcError::Usage("bad usage".to_owned());
        assert_eq!(usage_err.category(), ExitCategory::UsageOrIo);
        assert_eq!(usage_err.exit_code(), 1);

        let auth_err = PqcError::AuthenticationFailed;
        assert_eq!(auth_err.category(), ExitCategory::CryptoOrFormat);
        assert_eq!(auth_err.exit_code(), 2);

        let fmt_err = PqcError::Format("bad magic".to_owned());
        assert_eq!(fmt_err.category(), ExitCategory::CryptoOrFormat);
        assert_eq!(fmt_err.exit_code(), 2);

        let crypto_err = PqcError::Crypto("rng failed".to_owned());
        assert_eq!(crypto_err.category(), ExitCategory::CryptoOrFormat);
        assert_eq!(crypto_err.exit_code(), 2);
    }
}
