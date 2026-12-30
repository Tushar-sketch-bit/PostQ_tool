#![forbid(unsafe_code)]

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
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new public/private keypair (<name>.pub and <name>.key)
    Keygen {
        /// Output key prefix (creates <name>.pub and <name>.key)
        #[arg(long, value_name = "name")]
        out: PathBuf,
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

fn read_line_zeroizing<R: BufRead>(reader: &mut R) -> Result<Zeroizing<String>, PqcError> {
    let mut line = Zeroizing::new(String::new());
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Err(PqcError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected end of input while reading password",
        )));
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

fn prompt_password_once(prompt: &str) -> Result<Zeroizing<String>, PqcError> {
    if io::stdin().is_terminal() {
        Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
    } else {
        let mut stdin_lock = io::stdin().lock();
        read_line_zeroizing(&mut stdin_lock)
    }
}

fn prompt_password_twice() -> Result<Zeroizing<String>, PqcError> {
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

fn run(cli: Cli) -> Result<(), PqcError> {
    match cli.command {
        Commands::Keygen { out } => {
            pqc::check_keygen_preconditions(&out)?;
            let password = prompt_password_twice()?;
            let res = pqc::keygen(&out, password.as_bytes())?;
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
            let out_path = pqc::decrypt(&file, &key, out.as_deref(), force, password.as_bytes())?;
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

    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(err.exit_code() as u8)
        }
    }
}
