# Changelog

All notable changes to packwarden will be documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.1] — 2026-03-23

### Changed
- dep-manager and dep_manager were replaced with packwarden

## [1.0.0] — 2026-03-22

### Added
- Initial release.
- `check_dependencies()` — main entry point with tuple return.
- `PACKAGES_OK` / `PACKAGES_ERROR` status flags.
- `ErrorCode` enum with eight categorised error states.
- Full requirement validation — rejects pip flags, URLs, local paths.
- Venv name sanitisation — prevents path traversal via user input.
- System package manager support: `apt`, `dnf`, `pacman`, `zypper`, `brew`.
- Environment confusion detection (config vs active env mismatch).
- OS, CPU, RAM, GPU, and disk space detection.
- Disk space pre-flight check before every install attempt.
- pip availability check before any install attempt.
- `silent=True` mode for CI/CD contexts.
- Standalone CLI entry point (`packwarden` command).
- `--version` flag.
- Zero runtime dependencies — stdlib only.
- Python 3.8+ compatibility via `from __future__ import annotations`.