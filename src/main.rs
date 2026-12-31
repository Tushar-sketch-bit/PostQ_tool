#![forbid(unsafe_code)]

#[cfg(feature = "gui")]
mod gui_app;

use std::io::{self, BufRead, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, error::ErrorKind};
use zeroize::Zeroizing;

use pqc::error::PqcError;

#[derive(Parser)]
#[command(
    name = "pqc",
    version,
    about = "Post-quantum hybrid file encryption tool (X25519 + ML-KEM-768 + AES-256-GCM)"
)]
struct Cli {
    /// Run in command-line mode (also used automatically when a subcommand is given)
    #[arg(long)]
    cli: bool,

    /// Print the global key index dictionary (`~/.pqc/keys.json`) as JSON
    #[arg(long)]
    getkeys: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new public/private keypair (<name>.pub and <name>.key)
    Keygen {
        /// Output key name (or path prefix when --dir is omitted)
        #[arg(long, value_name = "name")]
        out: PathBuf,
        /// Existing directory where <name>.pub and <name>.key should be stored
        #[arg(long, value_name = "folder")]
        dir: Option<PathBuf>,
    },
    /// Encrypt a file using a recipient public key
    Encrypt {
        /// Input file to encrypt
        file: PathBuf,
        /// Recipient public key file (.pub)
        #[arg(long, value_name = "pub_key")]
        to: PathBuf,
        /// Output file path (defaults to <file>.pqenc)
        #[arg(long, value_name = "path")]
        out: Option<PathBuf>,
        /// Overwrite an existing output file
        #[arg(long)]
        force: bool,
    },
    /// Decrypt a .pqenc file using a private key
    Decrypt {
        /// Encrypted input file
        file: PathBuf,
        /// Private key file (.key)
        #[arg(long, value_name = "priv_key")]
        key: PathBuf,
        /// Output file path (defaults to stripping .pqenc)
        #[arg(long, value_name = "path")]
        out: Option<PathBuf>,
        /// Overwrite an existing output file
        #[arg(long)]
        force: bool,
    },
}

const MAX_PASSWORD_BYTES: usize = 4096;

fn read_line_zeroizing<R: BufRead>(reader: &mut R) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_BYTES + 2));
    loop {
        let avail = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(PqcError::Io(err)),
        };
        if avail.is_empty() {
            break;
        }
        let (chunk, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(i) => (&avail[..=i], true),
            None => (avail, false),
        };
        if line.len() + chunk.len() > MAX_PASSWORD_BYTES + 2 {
            // Drain only the consumed bytes up to the cap to avoid unbounded allocation.
            let n = chunk.len();
            reader.consume(n);
            return Err(PqcError::Usage(format!(
                "Password exceeds maximum length of {MAX_PASSWORD_BYTES} bytes."
            )));
        }
        line.extend_from_slice(chunk);
        let n = chunk.len();
        reader.consume(n);
        if done {
            break;
        }
    }
    if line.is_empty() {
        return Err(PqcError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected end of input while reading password",
        )));
    }
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
    if line.len() > MAX_PASSWORD_BYTES {
        return Err(PqcError::Usage(format!(
            "Password exceeds maximum length of {MAX_PASSWORD_BYTES} bytes."
        )));
    }
    Ok(line)
}

fn prompt_password_once(prompt: &str) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    if io::stdin().is_terminal() {
        Ok(Zeroizing::new(
            rpassword::prompt_password(prompt)?.into_bytes(),
        ))
    } else {
        let mut stdin_lock = io::stdin().lock();
        read_line_zeroizing(&mut stdin_lock)
    }
}

fn prompt_password_twice() -> Result<Zeroizing<Vec<u8>>, PqcError> {
    let pw1 = prompt_password_once("Enter password for private key: ")?;
    if pw1.is_empty() {
        return Err(PqcError::Usage("Password must not be empty.".to_owned()));
    }
    let pw2 = prompt_password_once("Confirm password: ")?;
    if *pw1 != *pw2 {
        return Err(PqcError::Usage("Passwords do not match.".to_owned()));
    }
    Ok(pw1)
}

fn run(command: Commands) -> Result<(), PqcError> {
    match command {
        Commands::Keygen { out, dir } => {
            let out_prefix = pqc::index::resolve_cli_keygen_prefix(&out, dir.as_deref())?;
            let index_path = pqc::index::default_index_path()?;
            pqc::check_keygen_indexed_preconditions(&out_prefix, &index_path)?;
            let password = prompt_password_twice()?;
            let res = pqc::keygen_indexed(&out_prefix, &password, &index_path)?;
            println!("Public key:  {}", res.pub_path.display());
            println!("Private key: {}", res.key_path.display());
            println!("SHA-256 fingerprint: {}", res.fingerprint);
        }
        Commands::Encrypt {
            file,
            to,
            out,
            force,
        } => {
            let res = pqc::encrypt(&file, &to, out.as_deref(), force)?;
            println!("Encrypted: {}", res.output_path.display());
            println!("SHA-256 fingerprint: {}", res.fingerprint);
        }
        Commands::Decrypt {
            file,
            key,
            out,
            force,
        } => {
            pqc::check_decrypt_preconditions(&file, &key, out.as_deref(), force)?;
            let password = prompt_password_once("Enter password for private key: ")?;
            let out_path = pqc::decrypt(&file, &key, out.as_deref(), force, &password)?;
            println!("Decrypted: {}", out_path.display());
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            };
        }
    };

    if cli.getkeys {
        if cli.command.is_some() {
            eprintln!("--getkeys cannot be combined with a subcommand.");
            return ExitCode::from(1);
        }
        return match pqc::index::default_index_path().and_then(|path| pqc::index::load_index(&path))
        {
            Ok(map) => {
                println!("{}", pqc::index::format_index_json(&map));
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{err}");
                ExitCode::from(err.exit_code() as u8)
            }
        };
    }

    let Some(command) = cli.command else {
        if cli.cli {
            eprintln!("Missing command in --cli mode. Run `pqc --help` for usage.");
            return ExitCode::from(1);
        }
        #[cfg(feature = "gui")]
        {
            return match gui_app::run() {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("GUI error: {err}");
                    ExitCode::from(1)
                }
            };
        }
        #[cfg(not(feature = "gui"))]
        {
            eprintln!("Missing command (built without GUI support). Run `pqc --help` for usage.");
            return ExitCode::from(1);
        }
    };

    match run(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(err.exit_code() as u8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_line_zeroizing_enforces_limit_and_single_terminator() {
        // Exact max length with LF and CRLF succeeds.
        let mut exact_lf = vec![b'a'; MAX_PASSWORD_BYTES];
        exact_lf.push(b'\n');
        let got = read_line_zeroizing(&mut Cursor::new(exact_lf)).unwrap();
        assert_eq!(got.len(), MAX_PASSWORD_BYTES);

        let mut exact_crlf = vec![b'b'; MAX_PASSWORD_BYTES];
        exact_crlf.extend_from_slice(b"\r\n");
        let got = read_line_zeroizing(&mut Cursor::new(exact_crlf)).unwrap();
        assert_eq!(got.len(), MAX_PASSWORD_BYTES);

        // One byte over max is rejected with Usage (exit 1).
        let mut over = vec![b'c'; MAX_PASSWORD_BYTES + 1];
        over.push(b'\n');
        let err = read_line_zeroizing(&mut Cursor::new(over)).unwrap_err();
        assert!(matches!(err, PqcError::Usage(_)));
        assert_eq!(err.exit_code(), 1);

        // Much larger input is rejected without reallocating past cap.
        let err =
            read_line_zeroizing(&mut Cursor::new(vec![b'x'; MAX_PASSWORD_BYTES * 4])).unwrap_err();
        assert!(matches!(err, PqcError::Usage(_)));

        // Only one trailing CRLF is stripped, preserving a literal trailing CR in password.
        let mut double_cr = Cursor::new(b"pw\r\r\nsecond\n");
        assert_eq!(
            read_line_zeroizing(&mut double_cr).unwrap().as_slice(),
            b"pw\r"
        );
        assert_eq!(
            read_line_zeroizing(&mut double_cr).unwrap().as_slice(),
            b"second"
        );

        // Immediate EOF returns I/O error.
        let err = read_line_zeroizing(&mut Cursor::new(b"")).unwrap_err();
        assert!(matches!(err, PqcError::Io(_)));
    }
}
