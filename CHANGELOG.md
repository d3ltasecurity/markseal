# Changelog

All notable changes to Markseal are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.2.1] - Unreleased

First public preview. Windows 11 only; the installer is not code-signed.
(0.2.0 was built as a draft but never published; its changes are part of this release.)

### Added

- New interface: four themes (Obsidian Cobalt, Editorial Ivory, Cyber Neon,
  Nordic Slate), command palette (`Ctrl+K`), focus mode, resizable sidebar,
  clickable outline, live word count and an unsaved-changes guard.
- Images that belong to an encrypted note are encrypted too, and are decrypted
  only in memory.
- Encrypting a note, or changing its passphrase, handles the note and its
  images as one all-or-nothing step.
- Auto-lock after idle time (default 5 minutes) and about one minute after the
  window is hidden or minimised.
- Panic key `Ctrl+Shift+L`: locks every decrypted note and clears the clipboard.
- Screen-capture shield: the window is hidden from screenshots, screen sharing
  and Windows Recall while a decrypted note is on screen.
- Markseal app icon (a page with a padlock); the source drawing is
  `src-tauri/icons/markseal-icon.svg`.
- `SECURITY.md` with the threat model, enforced boundaries and known
  limitations.

### Changed

- The project was renamed from MarkForge to Markseal. The app identifier is now
  `in.d3ltasecurity.markseal`. The file-format tags `MARKFORGE_ENC_V1` and
  `MARKFORGE_IMG_V1` are unchanged, so existing encrypted notes still open.
- The dialog for changing the passphrase of an encrypted note is now titled
  "Change passphrase" instead of "Encrypt note".
- The installer is a single NSIS `.exe` that installs for the current user.

### Security

- Each encrypted image is bound to its own file name, so it cannot be renamed
  or swapped with another image without failing authentication.
- With no workspace open, every file command is refused unless the path was
  picked in a native dialog.
- A file with more than one hard link is never zero-overwritten on delete.
- The app window starts with no access to local files; access is granted at
  runtime for the opened folder only.
- The out-of-view lock now also reads the native window state (on a 5-second
  poll and on every focus change, and once more just before it locks). Before this,
  a minimised window did not lock, because WebView2 does not report a minimised
  window as hidden (found in the installer test).
- HTML export sanitiser `ammonia` updated 4.2.4 -> 4.2.5 (RUSTSEC-2026-0533:
  mutation XSS through embedded SVG and MathML).
- `dompurify` updated 3.4.17 -> 3.5.1 (GHSA-qm7q-q8h9-jg8q, GHSA-hrxw-jjj6-2g2j,
  high). Used by the editor and the diagram renderer.
- `serde_json` updated 1.0.154 -> 1.0.157 (RUSTSEC-2026-0649, -0650, -0659),
  `url` 2.5.8 -> 2.5.9 (RUSTSEC-2026-0592) and `cookie` 0.18.2 -> 0.18.4
  (RUSTSEC-2026-0594). `serde` moved off the yanked 1.0.229.
- The WebView2 runtime is started with background networking, component
  updates and proxy auto-detection switched off. This removes the runtime's own
  start-up requests to Microsoft that Chromium's network log can see. One
  connection made by the runtime itself remains and cannot be switched off by
  an application; see "Known limitations" in `SECURITY.md`.

### Privacy

- Exporting or printing an encrypted note now asks first, because the HTML
  file, printout or PDF holds the note's text unencrypted.
- Exported HTML no longer loads images from the internet. Before this, opening
  an export could tell the image's server the reader's IP address and when the
  file was opened. Only images embedded in the file itself are shown.

### Known issues

- See "Known limitations" in `SECURITY.md` and "What is not ready yet" in
  `README.md`.

## [0.1.0] - not released

Internal builds under the name MarkForge. Never published.
