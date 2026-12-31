use std::collections::BTreeMap;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread::{self, JoinHandle};

use eframe::egui::{self, TextBuffer, text::CharIndex, text_edit::TextEditState};
use pqc::check_keygen_indexed_preconditions;
use pqc::gui::{
    GuiTask, GuiTaskResult, MAX_PASSWORD_BYTES, PreflightTarget, execute_task, preflight_decrypt,
    preflight_encrypt, read_public_key_fingerprint, resolve_keygen_prefix,
    validate_decrypt_password, validate_keygen_passwords,
};
use pqc::index::{default_index_path, format_index_json, key_files_exist, load_index, remove_key};
use rfd::FileDialog;
use zeroize::{Zeroize, Zeroizing};

/// Pre-allocated password buffer that refuses growth past `MAX_PASSWORD_BYTES`.
struct PasswordBuffer {
    inner: Zeroizing<String>,
}

impl PasswordBuffer {
    fn new() -> Self {
        Self {
            inner: Zeroizing::new(String::with_capacity(MAX_PASSWORD_BYTES)),
        }
    }

    fn clear_and_zeroize(&mut self) {
        self.inner.zeroize();
        let cap = self.inner.capacity();
        if cap < MAX_PASSWORD_BYTES {
            self.inner.reserve(MAX_PASSWORD_BYTES - cap);
        }
    }

    fn snapshot_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.inner.as_bytes().to_vec())
    }
}

impl TextBuffer for PasswordBuffer {
    fn is_mutable(&self) -> bool {
        true
    }

    fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    fn insert_text(&mut self, text: &str, char_index: CharIndex) -> usize {
        let remaining = MAX_PASSWORD_BYTES.saturating_sub(self.inner.len());
        if remaining == 0 {
            return 0;
        }
        let accepted = truncate_utf8_bytes(text, remaining);
        if accepted.is_empty() {
            return 0;
        }
        let byte_idx = self.byte_index_from_char_index(char_index);
        self.inner.insert_str(byte_idx.into(), accepted);
        accepted.chars().count()
    }

    fn delete_char_range(&mut self, char_range: Range<CharIndex>) {
        if char_range.start > char_range.end {
            return;
        }
        let byte_start: usize = self.byte_index_from_char_index(char_range.start).into();
        let byte_end: usize = self.byte_index_from_char_index(char_range.end).into();
        self.inner.drain(byte_start..byte_end);
    }

    fn clear(&mut self) {
        self.clear_and_zeroize();
    }

    fn type_id(&self) -> core::any::TypeId {
        core::any::TypeId::of::<Self>()
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Keygen,
    Encrypt,
    Decrypt,
    Keys,
}

enum StatusMessage {
    Success(String),
    Error(String),
}

struct PendingOverwrite {
    target: PathBuf,
    task: GuiTask,
}

struct ActiveWorker {
    rx: Receiver<GuiTaskResult>,
    handle: JoinHandle<()>,
}

struct PqcGuiApp {
    tab: Tab,
    status: Option<StatusMessage>,
    worker: Option<ActiveWorker>,
    pending_overwrite: Option<PendingOverwrite>,

    // Generate keys tab
    kg_folder: String,
    kg_name: String,
    kg_pw1: PasswordBuffer,
    kg_pw2: PasswordBuffer,
    kg_fingerprint: Option<String>,

    // Encrypt tab
    enc_input: String,
    enc_pub: String,
    enc_out: String,
    enc_pub_preview: Option<Result<String, String>>,
    enc_last_fingerprint: Option<String>,

    // Decrypt tab
    dec_input: String,
    dec_key: String,
    dec_out: String,
    dec_pw: PasswordBuffer,

    // Keys tab
    keys_index: BTreeMap<String, String>,
    keys_index_path: Option<PathBuf>,
    keys_index_error: Option<String>,
}

impl PqcGuiApp {
    fn new() -> Self {
        let mut app = Self {
            tab: Tab::Encrypt,
            status: None,
            worker: None,
            pending_overwrite: None,

            kg_folder: String::new(),
            kg_name: String::new(),
            kg_pw1: PasswordBuffer::new(),
            kg_pw2: PasswordBuffer::new(),
            kg_fingerprint: None,

            enc_input: String::new(),
            enc_pub: String::new(),
            enc_out: String::new(),
            enc_pub_preview: None,
            enc_last_fingerprint: None,

            dec_input: String::new(),
            dec_key: String::new(),
            dec_out: String::new(),
            dec_pw: PasswordBuffer::new(),

            keys_index: BTreeMap::new(),
            keys_index_path: None,
            keys_index_error: None,
        };
        app.refresh_keys_index();
        app
    }

    fn refresh_keys_index(&mut self) {
        match default_index_path() {
            Ok(path) => {
                match load_index(&path) {
                    Ok(map) => {
                        self.keys_index = map;
                        self.keys_index_error = None;
                    }
                    Err(err) => {
                        self.keys_index.clear();
                        self.keys_index_error = Some(err.to_string());
                    }
                }
                self.keys_index_path = Some(path);
            }
            Err(err) => {
                self.keys_index.clear();
                self.keys_index_path = None;
                self.keys_index_error = Some(err.to_string());
            }
        }
    }

    fn clear_passwords(&mut self) {
        self.kg_pw1.clear_and_zeroize();
        self.kg_pw2.clear_and_zeroize();
        self.dec_pw.clear_and_zeroize();
    }

    fn is_busy(&self) -> bool {
        self.worker.is_some() || self.pending_overwrite.is_some()
    }

    fn spawn_task(&mut self, ctx: &egui::Context, task: GuiTask) {
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();
        let handle = thread::spawn(move || {
            let result = execute_task(task);
            let _ = tx.send(result);
            repaint_ctx.request_repaint();
        });
        self.status = None;
        self.worker = Some(ActiveWorker { rx, handle });
    }

    fn poll_worker(&mut self) {
        let outcome = match &self.worker {
            Some(active) => match active.rx.try_recv() {
                Ok(res) => Some(Ok(res)),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Err(())),
            },
            None => None,
        };

        let Some(outcome) = outcome else {
            return;
        };

        if let Some(active) = self.worker.take() {
            let _ = active.handle.join();
        }

        match outcome {
            Ok(GuiTaskResult::Keygen(Ok(out))) => {
                self.kg_fingerprint = Some(out.fingerprint.clone());
                self.refresh_keys_index();
                self.status = Some(StatusMessage::Success(format!(
                    "Created {} and {}. SHA-256 fingerprint: {}",
                    out.pub_path.display(),
                    out.key_path.display(),
                    out.fingerprint
                )));
            }
            Ok(GuiTaskResult::Keygen(Err(err))) => {
                self.status = Some(StatusMessage::Error(err.to_string()));
            }
            Ok(GuiTaskResult::Encrypt(Ok(out))) => {
                self.enc_last_fingerprint = Some(out.fingerprint.clone());
                self.status = Some(StatusMessage::Success(format!(
                    "Encrypted to {}. SHA-256 fingerprint: {}",
                    out.output_path.display(),
                    out.fingerprint
                )));
            }
            Ok(GuiTaskResult::Encrypt(Err(err))) => {
                self.status = Some(StatusMessage::Error(err.to_string()));
            }
            Ok(GuiTaskResult::Decrypt(Ok(path))) => {
                self.status = Some(StatusMessage::Success(format!(
                    "Decrypted to {}.",
                    path.display()
                )));
            }
            Ok(GuiTaskResult::Decrypt(Err(err))) => {
                self.status = Some(StatusMessage::Error(err.to_string()));
            }
            Err(()) => {
                self.status = Some(StatusMessage::Error(
                    "Background operation ended unexpectedly.".to_owned(),
                ));
            }
        }
    }

    fn refresh_pub_preview(&mut self) {
        let trimmed = self.enc_pub.trim();
        if trimmed.is_empty() {
            self.enc_pub_preview = None;
            return;
        }
        self.enc_pub_preview =
            Some(read_public_key_fingerprint(Path::new(trimmed)).map_err(|err| err.to_string()));
    }

    fn handle_close_request(&mut self, ctx: &egui::Context) {
        if self.worker.is_some() && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.status = Some(StatusMessage::Error(
                "Please wait for the current operation to finish before closing.".to_owned(),
            ));
        }
    }

    fn render_keygen_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Generate Keypair");
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            ui.label("Output folder:");
            if ui.text_edit_singleline(&mut self.kg_folder).changed() {
                self.status = None;
            }
            if ui.button("Browse...").clicked()
                && let Some(folder) = FileDialog::new().pick_folder()
            {
                self.kg_folder = folder.display().to_string();
                self.status = None;
            }
        });

        ui.horizontal(|ui| {
            ui.label("Key name:");
            if ui.text_edit_singleline(&mut self.kg_name).changed() {
                self.status = None;
            }
        });
        ui.label("Creates <name>.pub and <name>.key. Existing key files are never overwritten.");
        ui.add_space(4.0);

        ui.horizontal(|ui| {
            ui.label("Password:");
            password_edit(ui, &mut self.kg_pw1);
        });
        ui.horizontal(|ui| {
            ui.label("Confirm password:");
            password_edit(ui, &mut self.kg_pw2);
        });
        ui.add_space(8.0);

        if ui.button("Generate Keys").clicked() {
            let pw1 = self.kg_pw1.snapshot_bytes();
            let pw2 = self.kg_pw2.snapshot_bytes();
            self.clear_passwords();

            let result = validate_keygen_passwords(&pw1, &pw2).and_then(|()| {
                let out_prefix = resolve_keygen_prefix(Path::new(&self.kg_folder), &self.kg_name)?;
                let index_path = default_index_path()?;
                check_keygen_indexed_preconditions(&out_prefix, &index_path)?;
                Ok((out_prefix, index_path))
            });
            match result {
                Ok((out_prefix, index_path)) => {
                    self.kg_fingerprint = None;
                    self.spawn_task(
                        ctx,
                        GuiTask::Keygen {
                            out_prefix,
                            password: pw1,
                            index_path,
                        },
                    );
                }
                Err(err) => {
                    self.status = Some(StatusMessage::Error(err.to_string()));
                }
            }
        }

        if let Some(fp) = &self.kg_fingerprint {
            ui.add_space(8.0);
            ui.label("SHA-256 fingerprint (share this to verify your .pub key):");
            ui.monospace(fp);
        }
    }

    fn render_encrypt_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Encrypt File");
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            ui.label("Input file:");
            if ui.text_edit_singleline(&mut self.enc_input).changed() {
                self.status = None;
            }
            if ui.button("Browse...").clicked()
                && let Some(path) = FileDialog::new().pick_file()
            {
                self.enc_input = path.display().to_string();
                self.status = None;
            }
        });

        ui.horizontal(|ui| {
            ui.label("Recipient .pub:");
            if ui.text_edit_singleline(&mut self.enc_pub).changed() {
                self.status = None;
                self.enc_last_fingerprint = None;
                self.refresh_pub_preview();
            }
            if ui.button("Browse...").clicked()
                && let Some(path) = FileDialog::new()
                    .add_filter("Public Key", &["pub"])
                    .pick_file()
            {
                self.enc_pub = path.display().to_string();
                self.status = None;
                self.enc_last_fingerprint = None;
                self.refresh_pub_preview();
            }
        });

        match &self.enc_pub_preview {
            Some(Ok(fp)) => {
                ui.label("Recipient SHA-256 fingerprint:");
                ui.monospace(fp);
            }
            Some(Err(err)) => {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    format!("Invalid public key: {err}"),
                );
            }
            None => {}
        }

        ui.horizontal(|ui| {
            ui.label("Output (optional):");
            if ui.text_edit_singleline(&mut self.enc_out).changed() {
                self.status = None;
            }
            if ui.button("Save As...").clicked()
                && let Some(path) = encrypt_save_dialog(&self.enc_input).save_file()
            {
                self.enc_out = path.display().to_string();
                self.status = None;
            }
        });
        ui.label("Leave output blank to write <input>.pqenc.");
        ui.add_space(8.0);

        if ui.button("Encrypt File").clicked() {
            let input = PathBuf::from(self.enc_input.trim());
            let recipient_pub = PathBuf::from(self.enc_pub.trim());
            let output = optional_path(&self.enc_out);

            match preflight_encrypt(&input, &recipient_pub, output.as_deref()) {
                Ok(PreflightTarget::Ready(_)) => {
                    self.spawn_task(
                        ctx,
                        GuiTask::Encrypt {
                            input,
                            recipient_pub,
                            output,
                            force: false,
                        },
                    );
                }
                Ok(PreflightTarget::NeedsOverwriteConfirmation(target)) => {
                    self.pending_overwrite = Some(PendingOverwrite {
                        target,
                        task: GuiTask::Encrypt {
                            input,
                            recipient_pub,
                            output,
                            force: true,
                        },
                    });
                }
                Err(err) => {
                    self.status = Some(StatusMessage::Error(err.to_string()));
                }
            }
        }

        if let Some(fp) = &self.enc_last_fingerprint {
            ui.add_space(8.0);
            ui.label("Last encrypted with SHA-256 fingerprint:");
            ui.monospace(fp);
        }
    }

    fn render_decrypt_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Decrypt File");
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            ui.label("Encrypted file:");
            if ui.text_edit_singleline(&mut self.dec_input).changed() {
                self.status = None;
            }
            if ui.button("Browse...").clicked()
                && let Some(path) = FileDialog::new()
                    .add_filter("Encrypted File", &["pqenc"])
                    .pick_file()
            {
                self.dec_input = path.display().to_string();
                self.status = None;
            }
        });

        ui.horizontal(|ui| {
            ui.label("Private .key:");
            if ui.text_edit_singleline(&mut self.dec_key).changed() {
                self.status = None;
            }
            if ui.button("Browse...").clicked()
                && let Some(path) = FileDialog::new()
                    .add_filter("Private Key", &["key"])
                    .pick_file()
            {
                self.dec_key = path.display().to_string();
                self.status = None;
            }
        });

        ui.horizontal(|ui| {
            ui.label("Output (optional):");
            if ui.text_edit_singleline(&mut self.dec_out).changed() {
                self.status = None;
            }
            if ui.button("Save As...").clicked()
                && let Some(path) = decrypt_save_dialog(&self.dec_input).save_file()
            {
                self.dec_out = path.display().to_string();
                self.status = None;
            }
        });
        ui.label("Leave output blank to strip .pqenc (required if input lacks .pqenc).");

        ui.horizontal(|ui| {
            ui.label("Password:");
            password_edit(ui, &mut self.dec_pw);
        });
        ui.add_space(8.0);

        if ui.button("Decrypt File").clicked() {
            let password = self.dec_pw.snapshot_bytes();
            self.clear_passwords();

            let input = PathBuf::from(self.dec_input.trim());
            let secret_key = PathBuf::from(self.dec_key.trim());
            let output = optional_path(&self.dec_out);

            let check = validate_decrypt_password(&password)
                .and_then(|()| preflight_decrypt(&input, &secret_key, output.as_deref()));
            match check {
                Ok(PreflightTarget::Ready(_)) => {
                    self.spawn_task(
                        ctx,
                        GuiTask::Decrypt {
                            input,
                            secret_key,
                            output,
                            force: false,
                            password,
                        },
                    );
                }
                Ok(PreflightTarget::NeedsOverwriteConfirmation(target)) => {
                    self.pending_overwrite = Some(PendingOverwrite {
                        target,
                        task: GuiTask::Decrypt {
                            input,
                            secret_key,
                            output,
                            force: true,
                            password,
                        },
                    });
                }
                Err(err) => {
                    self.status = Some(StatusMessage::Error(err.to_string()));
                }
            }
        }
    }

    fn render_keys_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Registered Keys");
            if ui.button("Refresh").clicked() {
                self.refresh_keys_index();
                self.status = None;
            }
        });
        if let Some(path) = &self.keys_index_path {
            ui.label(format!("Index file: {}", path.display()));
        }
        ui.label("Removing an entry updates the index only; it does not delete key files.");
        ui.add_space(6.0);

        if let Some(err) = &self.keys_index_error {
            ui.colored_label(egui::Color32::LIGHT_RED, err);
            return;
        }

        if self.keys_index.is_empty() {
            ui.label("No keys recorded yet.");
        } else {
            let mut to_remove: Option<String> = None;
            egui::ScrollArea::vertical()
                .max_height(150.0)
                .show(ui, |ui| {
                    for (name, dir) in &self.keys_index {
                        let exists = key_files_exist(name, dir);
                        ui.horizontal(|ui| {
                            ui.monospace(name);
                            ui.label(dir);
                            if exists {
                                ui.colored_label(egui::Color32::LIGHT_GREEN, "OK");
                            } else {
                                ui.colored_label(egui::Color32::YELLOW, "Missing files");
                            }
                            if ui.button("Remove entry").clicked() {
                                to_remove = Some(name.clone());
                            }
                        });
                    }
                });

            if let Some(name) = to_remove {
                match default_index_path().and_then(|p| remove_key(&p, &name)) {
                    Ok(_) => {
                        self.refresh_keys_index();
                        self.status = Some(StatusMessage::Success(format!(
                            "Removed '{name}' from the key index."
                        )));
                    }
                    Err(err) => {
                        self.status = Some(StatusMessage::Error(err.to_string()));
                    }
                }
            }
        }

        ui.add_space(8.0);
        ui.label("JSON format (same as pqc --getkeys):");
        ui.monospace(format_index_json(&self.keys_index));
    }

    fn render_overwrite_modal(&mut self, ctx: &egui::Context) {
        let Some(target) = self.pending_overwrite.as_ref().map(|p| p.target.clone()) else {
            return;
        };
        let mut confirm = false;
        let mut cancel = false;

        egui::Window::new("Confirm Overwrite")
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label("This output file already exists:");
                ui.monospace(target.display().to_string());
                ui.label("Overwrite it?");
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Overwrite").clicked() {
                        confirm = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });

        if confirm {
            if let Some(pending) = self.pending_overwrite.take() {
                self.spawn_task(ctx, pending.task);
            }
        } else if cancel {
            self.pending_overwrite = None;
            self.clear_passwords();
            self.status = Some(StatusMessage::Error("Operation cancelled.".to_owned()));
        }
    }
}

impl eframe::App for PqcGuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_worker();
        self.handle_close_request(&ctx);

        let busy = self.is_busy();
        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!busy, |ui| {
                    for (tab, label) in [
                        (Tab::Keygen, "Generate keys"),
                        (Tab::Encrypt, "Encrypt"),
                        (Tab::Decrypt, "Decrypt"),
                        (Tab::Keys, "Keys"),
                    ] {
                        if ui.selectable_label(self.tab == tab, label).clicked() && self.tab != tab
                        {
                            self.tab = tab;
                            self.status = None;
                            self.clear_passwords();
                            if tab == Tab::Keys {
                                self.refresh_keys_index();
                            }
                        }
                    }
                });
            });
            ui.separator();

            ui.add_enabled_ui(!busy, |ui| match self.tab {
                Tab::Keygen => self.render_keygen_tab(ui, &ctx),
                Tab::Encrypt => self.render_encrypt_tab(ui, &ctx),
                Tab::Decrypt => self.render_decrypt_tab(ui, &ctx),
                Tab::Keys => self.render_keys_tab(ui),
            });

            if self.worker.is_some() {
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Working...");
                });
            }

            if let Some(status) = &self.status {
                ui.add_space(10.0);
                match status {
                    StatusMessage::Success(msg) => {
                        ui.colored_label(egui::Color32::LIGHT_GREEN, msg);
                    }
                    StatusMessage::Error(msg) => {
                        ui.colored_label(egui::Color32::LIGHT_RED, msg);
                    }
                }
            }
        });

        self.render_overwrite_modal(&ctx);
    }

    fn on_exit(&mut self) {
        if let Some(active) = self.worker.take() {
            let _ = active.handle.join();
        }
        self.pending_overwrite = None;
        self.clear_passwords();
    }
}

fn password_edit(ui: &mut egui::Ui, buf: &mut PasswordBuffer) {
    let response = ui.add(egui::TextEdit::singleline(buf).password(true));
    // Clear egui's TextEditState Undoer every frame; transient snapshots cannot be zeroized.
    if let Some(mut state) = TextEditState::load(ui.ctx(), response.id) {
        state.clear_undoer();
        state.store(ui.ctx(), response.id);
    }
}

fn optional_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn encrypt_save_dialog(input: &str) -> FileDialog {
    let mut dialog = FileDialog::new();
    let input_path = Path::new(input.trim());
    if let Some(parent) = input_path.parent()
        && !parent.as_os_str().is_empty()
    {
        dialog = dialog.set_directory(parent);
    }
    if let Some(name) = input_path.file_name() {
        let mut suggested = name.to_os_string();
        suggested.push(".pqenc");
        dialog = dialog.set_file_name(suggested.to_string_lossy());
    }
    dialog
}

fn decrypt_save_dialog(input: &str) -> FileDialog {
    let mut dialog = FileDialog::new();
    let input_path = Path::new(input.trim());
    if let Some(parent) = input_path.parent()
        && !parent.as_os_str().is_empty()
    {
        dialog = dialog.set_directory(parent);
    }
    if let Some(name) = input_path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|s| s.strip_suffix(".pqenc"))
        && !name.is_empty()
    {
        dialog = dialog.set_file_name(name);
    }
    dialog
}

pub fn run() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([620.0, 420.0]),
        ..Default::default()
    };
    eframe::run_native(
        "pqc — Post-Quantum File Encryption (not audited)",
        options,
        Box::new(|_cc| Ok(Box::new(PqcGuiApp::new()))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_buffer_truncates_utf8_at_max_bytes_and_zeroizes() {
        let mut buf = PasswordBuffer::new();
        let initial_cap = buf.inner.capacity();
        assert!(initial_cap >= MAX_PASSWORD_BYTES);

        let prefix = "a".repeat(MAX_PASSWORD_BYTES - 1);
        assert_eq!(buf.insert_text(&prefix, CharIndex(0)), prefix.len());
        // 2-byte UTF-8 char must not fit in the single remaining byte.
        assert_eq!(buf.insert_text("é", CharIndex(prefix.len())), 0);
        assert_eq!(buf.as_str().len(), MAX_PASSWORD_BYTES - 1);
        // 1-byte ASCII char fits exactly.
        assert_eq!(buf.insert_text("z", CharIndex(prefix.len())), 1);
        assert_eq!(buf.as_str().len(), MAX_PASSWORD_BYTES);
        assert_eq!(buf.insert_text("!", CharIndex(MAX_PASSWORD_BYTES)), 0);
        assert_eq!(buf.inner.capacity(), initial_cap);

        buf.clear_and_zeroize();
        assert!(buf.as_str().is_empty());
        assert!(buf.inner.capacity() >= MAX_PASSWORD_BYTES);
    }
}
