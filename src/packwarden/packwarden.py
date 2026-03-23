"""
===------------------------======------------------------===

       packwarden.py

===------------------------======------------------------===
    Author: Aidan A. Bradley    Date: March 22nd, 2026
===------------------------======------------------------===
    A self-contained, drop-in Python dependency management module.

    Handles:
        - First-time runs (no venv, no packages)
        - Returning users (venv/packages already set up)
        - Confused environments (path/venv mismatch with saved config)
        - OS and hardware detection to guide install decisions

    Usage from a parent program:

        from packwarden import check_dependencies, PACKAGES_OK, PACKAGES_ERROR

        status, info = check_dependencies(["pandas", "matplotlib", "scipy"])

        if status == PACKAGES_ERROR:
            print(f"Setup failed: {info['error_code']}")
            sys.exit(1)

        if info.get("requires_relaunch"):
            print(f"Activate your venv first:")
            print(f"  {info['activate_hint']}")
            sys.exit(0)

        # Safe to import your dependencies here.

    Can also be run standalone for diagnostics:

        python packwarden.py                         # system info dump
        python packwarden.py pandas matplotlib       # check packages
        python packwarden.py -r requirements.txt     # check from file
        python packwarden.py pandas --silent         # non-interactive / CI

===------------------------======------------------------===
    Security model:
        - No network calls are made by this module directly.
          All network activity is delegated to pip or the system
          package manager, both of which are already trusted by
          the operating system.
        - All package names and venv names are validated against
          strict regex allowlists before being passed to any
          subprocess. Shell injection via crafted package names
          is not possible because shell=True is never used.
        - No subprocess call uses shell=True.
        - Requirements passed in from a file are sanitised to
          reject pip flags, URLs, and local paths.
        - The config file stores only local filesystem paths and
          timestamps. No credentials, tokens, or PII are written.
        - Hardware info is collected locally and returned to the
          caller; it is never transmitted anywhere by this module.
===------------------------======------------------------===
"""

# ── Compatibility note ────────────────────────────────────────────
# `from __future__ import annotations` makes all type annotations
# lazy strings at parse time. This allows `list[str]` and `dict[k,v]`
# syntax on Python 3.8 and 3.9 without an ImportError, because the
# annotations are never evaluated at runtime unless explicitly
# inspected with get_type_hints(). This MUST be the first statement.
from __future__ import annotations

import sys
import os
import platform
import subprocess
import json
import shutil
import re
from pathlib import Path
from enum import Enum
from datetime import datetime
from typing import Optional


# ── Module metadata ───────────────────────────────────────────────
__version__ = "1.0.1"
__all__     = ["check_dependencies", "PACKAGES_OK", "PACKAGES_ERROR", "ErrorCode"]


# ── Python version gate ───────────────────────────────────────────
# Checked at import time so the error message is clear and immediate,
# rather than a confusing SyntaxError or AttributeError later.
if sys.version_info < (3, 8):
    raise RuntimeError(
        f"packwarden {__version__} requires Python 3.8 or newer.\n"
        f"You are running Python {platform.python_version()}.\n"
        f"Please upgrade your Python installation."
    )


# ===------------------------======------------------------===
#                         STATUS FLAGS
# ===------------------------======------------------------===
#
# These string constants are what the parent program uses to
# branch on the return value of check_dependencies().
#

PACKAGES_OK     = "PACKAGES_OK"
PACKAGES_ERROR  = "PACKAGES_ERROR"


class ErrorCode(Enum):
    """Fine-grained error categories carried in the info dict."""
    USER_CANCELLED      = "USER_CANCELLED"      # User declined a prompt
    INSTALL_FAILED      = "INSTALL_FAILED"      # pip / package manager non-zero exit
    PERMISSION_DENIED   = "PERMISSION_DENIED"   # Filesystem or sudo permission error
    ENV_CONFUSED        = "ENV_CONFUSED"        # Config disagrees with active env
    VENV_CREATE_FAIL    = "VENV_CREATE_FAIL"    # Could not create a venv
    PIP_UNAVAILABLE     = "PIP_UNAVAILABLE"     # pip module not found for this Python
    INVALID_REQUIREMENT = "INVALID_REQUIREMENT" # A requirement failed validation
    LOW_DISK_SPACE      = "LOW_DISK_SPACE"      # Not enough free space to install
    UNKNOWN             = "UNKNOWN"             # Catch-all


# ===------------------------======------------------------===
#                    SECURITY: VALIDATION
# ===------------------------======------------------------===
#
# All user-supplied and file-supplied strings are validated
# through these functions before reaching any subprocess call.
# This is the primary defence against injection attacks.
#

# Allowlist for pip/PyPI package names.
# Follows PEP 508 / PyPA normalisation rules:
#   - Start and end with alphanumeric
#   - Middle may contain alphanumeric, hyphens, underscores, dots
# Version specifiers (>=, ==, etc.) and extras ([extra]) are stripped
# by normalize_requirement() before the name reaches this check.
_RE_SAFE_PKG_NAME = re.compile(
    r'^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$'
)

# Allowlist for system package names (apt, dnf, pacman, zypper).
# System names are lowercase and may include +, following distro conventions.
_RE_SAFE_SYS_PKG_NAME = re.compile(
    r'^[a-z0-9][a-z0-9.+_-]*$'
)

# Minimum free disk space (GB) required before attempting an install.
# 0.5 GB is conservative; most packages are well under 200 MB,
# but pip needs working space for the wheel cache as well.
MIN_INSTALL_DISK_GB: float = 0.5


def _validate_package_name(name: str) -> bool:
    """
    Return True if 'name' is a legitimate pip package name.
    Call this on the bare name AFTER stripping version specifiers.
    """
    return bool(_RE_SAFE_PKG_NAME.match(name))


def _validate_system_package_names(names: list[str]) -> tuple[list[str], list[str]]:
    """
    Split a list of system package names into (valid, rejected).
    System names come from our own hardcoded dict so this is defence
    in depth — but we validate regardless.
    """
    valid:    list[str] = []
    rejected: list[str] = []
    for name in names:
        if _RE_SAFE_SYS_PKG_NAME.match(name):
            valid.append(name)
        else:
            rejected.append(name)
    return valid, rejected


def _validate_requirements(requirements: list[str]) -> tuple[list[str], list[str]]:
    """
    Split a requirements list into (safe, rejected).

    Rejected entries:
      - Blank lines and pure comment lines  (silently skipped)
      - Pip flags:               -r, --index-url, --extra-index-url, etc.
      - VCS / URL installs:      git+https://, http://, file://
      - Local path installs:     ./foo, ../bar, /absolute, C:\\path
      - Names that fail the package name allowlist regex

    This is especially important when requirements come from a file
    rather than being hardcoded in the calling program, since a
    crafted requirements.txt could otherwise try to redirect pip to a
    malicious index or install from an arbitrary URL.

    Note: this module is intentionally designed for known PyPI packages
    only. Exotic install schemes are rejected by design, not just for
    security reasons.
    """
    safe:     list[str] = []
    rejected: list[str] = []

    for raw in requirements:
        # Strip inline comments and surrounding whitespace.
        req = raw.split('#')[0].strip()
        if not req:
            continue  # blank or comment-only line — silently skip

        # Reject pip flags (anything starting with -)
        if req.startswith('-'):
            rejected.append(raw)
            continue

        # Reject URL schemes
        if re.match(r'^(git\+|https?://|file://|svn\+|hg\+|bzr\+)',
                    req, re.IGNORECASE):
            rejected.append(raw)
            continue

        # Reject local paths
        if re.match(r'^\.\.?[/\\]|^[/\\]|^[A-Za-z]:[/\\]', req):
            rejected.append(raw)
            continue

        # Validate the bare package name
        bare = re.split(r'[>=<!~\[\s@;]', req)[0].strip()
        if not bare or not _validate_package_name(bare):
            rejected.append(raw)
            continue

        safe.append(req)

    return safe, rejected


def _sanitize_venv_name(name: str) -> Optional[str]:
    """
    Ensure a user-provided venv name is a safe single directory component.
    Returns the sanitized name, or None if it is not acceptable.

    Rejects:
      - Empty strings
      - Path separators (/ \\ or null byte)  — prevents path traversal
      - The special names '.' and '..'
      - Names starting with '..'             — catches '..foo' style traversal
      - Anything not matching [A-Za-z0-9][A-Za-z0-9._-]*
    """
    name = name.strip()
    if not name:
        return None
    if any(c in name for c in ('/', '\\', '\x00')):
        return None
    if name in ('.', '..') or name.startswith('..'):
        return None
    if not re.match(r'^[A-Za-z0-9][A-Za-z0-9._-]*$', name):
        return None
    return name


# ===------------------------======------------------------===
#                    KNOWN PACKAGE ALIASES
# ===------------------------======------------------------===
# Maps import names to pip install names for packages where the
# two differ. Only entries where the names genuinely differ are
# listed; if `import foo` installs with `pip install foo`, no
# entry is needed.
#
# Organised by domain for ease of maintenance.
# ===------------------------======------------------------===

_IMPORT_TO_PIP: dict[str, str] = {

    # ── Computer Vision ───────────────────────────────────────────
    # opencv-python ships the standard build (no non-free algos).
    # opencv-contrib-python includes extra modules (e.g. ArUco markers).
    # Both import as cv2; choose whichever your project needs.
    "cv2":                  "opencv-python",

    # ── Image Processing ──────────────────────────────────────────
    # Pillow is a fork of the defunct PIL library, kept the namespace.
    "PIL":                  "pillow",
    "Image":                "pillow",        # from PIL import Image

    # ── Machine Learning / Data Science ──────────────────────────
    # scikit-learn uses the sklearn namespace internally.
    # The PyPI package literally named "sklearn" is a deprecated stub.
    "sklearn":              "scikit-learn",
    # scikit-image follows the same pattern.
    "skimage":              "scikit-image",
    # PyTorch: everyone calls it "PyTorch" but the install name is "torch".
    # Listed so that "pip install pytorch" confusion is caught early.
    "torch":                "torch",

    # ── Web Scraping / HTTP ───────────────────────────────────────
    "bs4":                  "beautifulsoup4",
    "dateutil":             "python-dateutil",
    "multipart":            "python-multipart",
    # websocket-client (import websocket) is a completely different
    # package from websockets (import websockets) — both are common.
    "websocket":            "websocket-client",
    "google.auth":          "google-auth",
    "googleapiclient":      "google-api-python-client",
    "telegram":             "python-telegram-bot",
    # discord.py — pip name includes ".py", import does not.
    "discord":              "discord.py",

    # ── GUI Toolkits ──────────────────────────────────────────────
    "wx":                   "wxPython",
    "gi":                   "PyGObject",     # GLib/GTK binding
    "sdl2":                 "PySDL2",

    # ── Serial / Hardware ─────────────────────────────────────────
    "serial":               "pyserial",
    "usb":                  "pyusb",
    "pyautogui":            "PyAutoGUI",
    # pywin32 installs several win32* modules under one package.
    "win32api":             "pywin32",
    "win32con":             "pywin32",
    "win32gui":             "pywin32",
    "win32com":             "pywin32",
    "pywintypes":           "pywin32",

    # ── Configuration / Environment ───────────────────────────────
    "dotenv":               "python-dotenv",
    "decouple":             "python-decouple",
    "yaml":                 "PyYAML",
    # toml (pre-3.11). In Python 3.11+, use tomllib from stdlib.
    "toml":                 "toml",

    # ── Cryptography ──────────────────────────────────────────────
    # pycryptodome (Crypto namespace) — drop-in for old PyCrypto.
    # pycryptodomex (Cryptodome namespace) — standalone, no conflicts.
    "Crypto":               "pycryptodome",
    "Cryptodome":           "pycryptodomex",
    "OpenSSL":              "pyOpenSSL",
    "nacl":                 "PyNaCl",        # binding to libsodium

    # ── Databases ─────────────────────────────────────────────────
    "MySQLdb":              "mysqlclient",
    # psycopg2-binary is the pre-compiled wheel; use psycopg2 (no -binary)
    # in production for better performance and control.
    "psycopg2":             "psycopg2-binary",
    "cassandra":            "cassandra-driver",

    # ── Serialisation / Data Formats ─────────────────────────────
    # PyMuPDF imports as fitz — a legacy internal name from MuPDF.
    "fitz":                 "PyMuPDF",
    "docx":                 "python-docx",
    "pptx":                 "python-pptx",
    "xlsxwriter":           "XlsxWriter",
    "google.protobuf":      "protobuf",

    # ── Networking / Messaging ────────────────────────────────────
    "zmq":                  "pyzmq",         # ZeroMQ bindings
    "grpc":                 "grpcio",
    "ldap":                 "python-ldap",

    # ── Audio / Video ─────────────────────────────────────────────
    "ffmpeg":               "python-ffmpeg",
    "pyaudio":              "PyAudio",
    "soundfile":            "SoundFile",
    "av":                   "av",            # PyAV

    # ── Speech ────────────────────────────────────────────────────
    "speech_recognition":   "SpeechRecognition",

    # ── Authentication / JWT ──────────────────────────────────────
    "jwt":                  "PyJWT",

    # ── Geospatial ────────────────────────────────────────────────
    "osgeo":                "GDAL",
    "fiona":                "Fiona",
    "shapely":              "Shapely",

    # ── Utilities / Stdlib Extensions ─────────────────────────────
    "pkg_resources":        "setuptools",
    "attr":                 "attrs",
    "magic":                "python-magic",
    "pygments":             "Pygments",
    "jinja2":               "Jinja2",
    "markupsafe":           "MarkupSafe",
    "tz":                   "pytz",
    "Levenshtein":          "python-Levenshtein",
    "more_itertools":       "more-itertools",
    "debug_toolbar":        "django-debug-toolbar",
    "sqlalchemy":           "SQLAlchemy",

    # ── Web Frameworks (Flask extensions) ─────────────────────────
    # Flask extensions use underscores in import, hyphens in pip name.
    "flask_login":          "flask-login",
    "flask_sqlalchemy":     "flask-sqlalchemy",
    "flask_wtf":            "flask-wtf",
    "flask_mail":           "flask-mail",
    "flask_migrate":        "flask-migrate",
    "flask_cors":           "flask-cors",

    # ── Google Cloud ──────────────────────────────────────────────
    "google.cloud.bigquery":  "google-cloud-bigquery",
    "google.cloud.storage":   "google-cloud-storage",
    "google.cloud.pubsub":    "google-cloud-pubsub",
    "google.cloud.firestore": "google-cloud-firestore",
}


# Maps pip package names → system package names per package manager.
_SYSTEM_PKG_NAMES: dict[str, dict[str, str]] = {
    # ── apt (Debian, Ubuntu, Raspberry Pi OS, etc.) ───────────────
    "apt": {
        "pandas":         "python3-pandas",
        "numpy":          "python3-numpy",
        "matplotlib":     "python3-matplotlib",
        "scipy":          "python3-scipy",
        "tk":             "python3-tk",
        "tkinter":        "python3-tk",
        "pyqt5":          "python3-pyqt5",
        "pyqt6":          "python3-pyqt6",
        "beautifulsoup4": "python3-bs4",
        "requests":       "python3-requests",
        "websockets":     "python3-websockets",
        "pillow":         "python3-pil",
        "cryptography":   "python3-cryptography",
        "paramiko":       "python3-paramiko",
        "psutil":         "python3-psutil",
        "lxml":           "python3-lxml",
        "pyyaml":         "python3-yaml",
        # selenium and opencv have no reliable apt equivalent —
        # intentionally omitted so they fall through to pip fallback.
    },

    # ── dnf (Fedora, RHEL, CentOS Stream) ────────────────────────
    "dnf": {
        "pandas":         "python3-pandas",
        "numpy":          "python3-numpy",
        "matplotlib":     "python3-matplotlib",
        "scipy":          "python3-scipy",
        "tk":             "python3-tkinter",
        "tkinter":        "python3-tkinter",
        "pyqt5":          "python3-qt5",
        "beautifulsoup4": "python3-beautifulsoup4",
        "requests":       "python3-requests",
        "pillow":         "python3-pillow",
        "cryptography":   "python3-cryptography",
        "psutil":         "python3-psutil",
        "lxml":           "python3-lxml",
        "pyyaml":         "python3-pyyaml",
    },

    # ── pacman (Arch Linux, Manjaro) ──────────────────────────────
    # Arch drops the "3" — packages are just "python-<name>"
    "pacman": {
        "pandas":         "python-pandas",
        "numpy":          "python-numpy",
        "matplotlib":     "python-matplotlib",
        "scipy":          "python-scipy",
        "tk":             "tk",
        "tkinter":        "tk",
        "pyqt5":          "python-pyqt5",
        "pyqt6":          "python-pyqt6",
        "beautifulsoup4": "python-beautifulsoup4",
        "requests":       "python-requests",
        "websockets":     "python-websockets",
        "pillow":         "python-pillow",
        "selenium":       "python-selenium",
        "cryptography":   "python-cryptography",
        "psutil":         "python-psutil",
        "lxml":           "python-lxml",
        "pyyaml":         "python-yaml",
        "opencv-python":  "python-opencv",
    },

    # ── zypper (openSUSE) ─────────────────────────────────────────
    "zypper": {
        "pandas":         "python3-pandas",
        "numpy":          "python3-numpy",
        "matplotlib":     "python3-matplotlib",
        "scipy":          "python3-scipy",
        "beautifulsoup4": "python3-beautifulsoup4",
        "requests":       "python3-requests",
        "pillow":         "python3-Pillow",
        "pyyaml":         "python3-PyYAML",
        "psutil":         "python3-psutil",
        "lxml":           "python3-lxml",
    },

    # ── brew (macOS) ──────────────────────────────────────────────
    # Brew's Python coverage is sparse. Unlisted packages fall through
    # to pip automatically.
    "brew": {
        "numpy":    "numpy",
        "scipy":    "scipy",
        "pillow":   "pillow",
        "requests": "python-requests",
    },
}


DEFAULT_CONFIG_FILENAME = ".packwarden_config.json"


# ===------------------------======------------------------===
#                    ENVIRONMENT DETECTION
# ===------------------------======------------------------===

def detect_python_env() -> dict:
    """
    Detect everything about the currently active Python environment.

    Returns a dict with:
      in_venv           bool  — True if inside a venv or virtualenv
      in_conda          bool  — True if a conda environment is active
      venv_path         str   — sys.prefix if in a venv, else None
      base_prefix       str   — The system Python prefix (not the venv)
      python_executable str   — Absolute path to the running Python binary
      python_version    str   — e.g. "3.11.4"
    """
    # virtualenv sets sys.real_prefix.
    # venv (stdlib) sets sys.base_prefix != sys.prefix.
    in_venv = (
        hasattr(sys, "real_prefix")
        or (hasattr(sys, "base_prefix") and sys.base_prefix != sys.prefix)
    )

    # Check both env vars: CONDA_DEFAULT_ENV is set by `conda activate`,
    # but CONDA_PREFIX is more reliably present and is set even in the
    # base environment on some conda installations.
    in_conda = (
        "CONDA_DEFAULT_ENV" in os.environ
        or "CONDA_PREFIX"   in os.environ
    )

    return {
        "python_version":    platform.python_version(),
        "python_executable": sys.executable,
        "in_venv":           in_venv,
        "in_conda":          in_conda,
        "venv_path":         sys.prefix if in_venv else None,
        "base_prefix":       getattr(sys, "base_prefix", sys.prefix),
        "sys_prefix":        sys.prefix,
    }


def detect_environment_confusion(env: dict, config: dict) -> dict:
    """
    Check whether the current environment disagrees with stored config.

    Catches three real-world failure modes:
      1. The saved venv path differs from where we're actually running.
      2. Conda and a virtualenv are both active simultaneously.
      3. The Python executable lives outside its own reported prefix
         (PATH ordering problem).

    Returns:
      confused  bool       — True if any issue was found
      reasons   list[str]  — Human-readable explanation of each issue
    """
    reasons: list[str] = []

    # Issue 1: Config remembers a specific venv, but we're somewhere else.
    if config.get("venv_path"):
        try:
            expected = Path(config["venv_path"]).resolve()
            actual   = Path(sys.prefix).resolve()
            if expected != actual:
                reasons.append(
                    f"Config expected venv at:\n"
                    f"      {expected}\n"
                    f"    but you are currently running from:\n"
                    f"      {actual}"
                )
        except (TypeError, ValueError):
            # Corrupt path value in config.
            reasons.append(
                "Config contains an unreadable 'venv_path' value. "
                "The config file may be corrupt."
            )

    # Issue 2: Conda and venv both active simultaneously.
    if env["in_venv"] and env["in_conda"]:
        reasons.append(
            "Both a conda environment and a virtualenv appear to be active "
            "simultaneously. This can cause package resolution conflicts."
        )

    # Issue 3: Python executable lives outside its own prefix (PATH confusion).
    try:
        exe    = Path(sys.executable).resolve()
        prefix = Path(sys.prefix).resolve()
        try:
            exe.relative_to(prefix)
        except ValueError:
            reasons.append(
                f"Python executable:\n"
                f"      {exe}\n"
                f"    is not inside the current environment prefix:\n"
                f"      {prefix}\n"
                f"    This usually means your PATH is pointing to a different "
                f"Python than the one your environment was built on."
            )
    except Exception:
        pass  # If path resolution fails for any reason, skip this check.

    return {"confused": bool(reasons), "reasons": reasons}


# ===------------------------======------------------------===
#                  OPERATING SYSTEM DETECTION
# ===------------------------======------------------------===

def detect_os() -> dict:
    """
    Detect OS type, version, and architecture.

    The is_windows / is_mac / is_linux flags are used throughout this
    module to choose the right shell commands and file paths.
    """
    system = platform.system()
    return {
        "os":         system,
        "os_version": platform.version(),
        "os_release": platform.release(),
        "machine":    platform.machine(),
        "is_windows": system == "Windows",
        "is_mac":     system == "Darwin",
        "is_linux":   system == "Linux",
    }


# ===------------------------======------------------------===
#                      HARDWARE DETECTION
# ===------------------------======------------------------===

def detect_hardware() -> dict:
    """Collect CPU, RAM, GPU, and free disk space."""
    return {
        "cpu_count":    os.cpu_count(),
        "cpu_name":     _get_cpu_name(),
        "ram_gb":       _get_ram_gb(),
        "gpu":          _get_gpu_info(),
        "disk_free_gb": _get_disk_free_gb(),
    }


def _get_cpu_name() -> str:
    try:
        system = platform.system()
        if system == "Windows":
            # Try PowerShell (Get-CimInstance) first.
            # wmic is deprecated on Windows 10 22H2+ and may be absent.
            try:
                r = subprocess.run(
                    [
                        "powershell", "-NoProfile", "-NonInteractive",
                        "-Command", "(Get-CimInstance Win32_Processor).Name"
                    ],
                    capture_output=True, text=True, timeout=5
                )
                if r.returncode == 0 and r.stdout.strip():
                    return r.stdout.strip()
            except Exception:
                pass
            # Fallback: winreg (no subprocess, always available on Windows)
            try:
                import winreg
                key = winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
                )
                return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
            except Exception:
                pass

        elif system == "Darwin":
            r = subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                capture_output=True, text=True, timeout=5
            )
            if r.returncode == 0:
                return r.stdout.strip()

        else:  # Linux / other POSIX
            with open("/proc/cpuinfo") as f:
                for line in f:
                    if "model name" in line:
                        return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return "Unknown"


def _get_ram_gb() -> float:
    try:
        system = platform.system()
        if system == "Windows":
            # PowerShell first (wmic is deprecated on Windows 10 22H2+).
            try:
                r = subprocess.run(
                    [
                        "powershell", "-NoProfile", "-NonInteractive",
                        "-Command",
                        "(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory"
                    ],
                    capture_output=True, text=True, timeout=5
                )
                if r.returncode == 0 and r.stdout.strip():
                    return round(int(r.stdout.strip()) / (1024 ** 3), 2)
            except Exception:
                pass
            # Fallback: wmic for older Windows versions
            try:
                r = subprocess.run(
                    ["wmic", "computersystem", "get", "TotalPhysicalMemory"],
                    capture_output=True, text=True, timeout=5
                )
                lines = [l.strip() for l in r.stdout.splitlines() if l.strip()]
                if len(lines) >= 2:
                    return round(int(lines[1]) / (1024 ** 3), 2)
            except Exception:
                pass

        elif system == "Darwin":
            r = subprocess.run(
                ["sysctl", "-n", "hw.memsize"],
                capture_output=True, text=True, timeout=5
            )
            if r.returncode == 0:
                return round(int(r.stdout.strip()) / (1024 ** 3), 2)

        else:  # Linux
            with open("/proc/meminfo") as f:
                for line in f:
                    if "MemTotal" in line:
                        kb = int(line.split()[1])
                        return round(kb / (1024 ** 2), 2)
    except Exception:
        pass
    return -1.0


def _get_gpu_info() -> list[dict]:
    """
    Try several methods to detect GPUs, in order of specificity.
    Returns a list of dicts (one per GPU), or a single "none detected" entry.
    No GPU tool output is ever used to construct shell commands — it is
    only read as data.
    """
    gpus: list[dict] = []

    # ── NVIDIA via nvidia-smi ─────────────────────────────────────
    try:
        r = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,memory.total,driver_version",
                "--format=csv,noheader,nounits"
            ],
            capture_output=True, text=True, timeout=5
        )
        if r.returncode == 0 and r.stdout.strip():
            for line in r.stdout.strip().splitlines():
                parts = [p.strip() for p in line.split(",")]
                if len(parts) >= 3:
                    gpus.append({
                        "vendor":  "NVIDIA",
                        "name":    parts[0],
                        "vram_mb": parts[1],
                        "driver":  parts[2],
                    })
            if gpus:
                return gpus
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # ── AMD via rocm-smi ──────────────────────────────────────────
    try:
        r = subprocess.run(
            ["rocm-smi", "--showproductname"],
            capture_output=True, text=True, timeout=5
        )
        if r.returncode == 0 and r.stdout.strip():
            # Take only non-blank lines that contain "GPU" and
            # skip header/separator lines (those start with "=").
            name_lines = [
                l.strip() for l in r.stdout.strip().splitlines()
                if l.strip() and not l.startswith("=") and "GPU" in l
            ]
            for name in name_lines:
                gpus.append({"vendor": "AMD", "name": name, "driver": "ROCm"})
            if gpus:
                return gpus
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # ── Fallback: lspci on Linux ──────────────────────────────────
    if platform.system() == "Linux":
        try:
            r = subprocess.run(
                ["lspci"], capture_output=True, text=True, timeout=5
            )
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    if "VGA" in line or "3D controller" in line:
                        gpus.append({
                            "vendor": "Unknown",
                            "name":   line.split(":", 2)[-1].strip(),
                        })
                if gpus:
                    return gpus
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

    return gpus if gpus else [{"vendor": "Unknown", "name": "None detected"}]


def _get_disk_free_gb() -> float:
    try:
        usage = shutil.disk_usage(Path.home())
        return round(usage.free / (1024 ** 3), 2)
    except Exception:
        return -1.0


# ===------------------------======------------------------===
#                      PACKAGE DETECTION
# ===------------------------======------------------------===

def _check_pip_available() -> tuple[bool, str]:
    """
    Verify that pip is accessible via the current Python interpreter.
    Returns (available, version_string_or_error_message).

    Checked before attempting any install so we surface a clear
    error rather than a confusing pip subprocess failure.
    """
    try:
        r = subprocess.run(
            [sys.executable, "-m", "pip", "--version"],
            capture_output=True, text=True, timeout=10
        )
        if r.returncode == 0:
            return True, r.stdout.strip()
        return False, r.stderr.strip()
    except FileNotFoundError:
        return False, f"Python executable not found: {sys.executable}"
    except subprocess.TimeoutExpired:
        return False, "pip --version timed out after 10 seconds"
    except Exception as e:
        return False, str(e)


def _check_disk_space(min_gb: float = MIN_INSTALL_DISK_GB) -> bool:
    """
    Return True if there is at least min_gb free on the home partition.
    Fails open (returns True) if the check itself errors — it would be
    worse to block a valid install than to proceed when space is tight,
    since pip will give its own error if it actually runs out.
    """
    try:
        free_gb = shutil.disk_usage(Path.home()).free / (1024 ** 3)
        return free_gb >= min_gb
    except Exception:
        return True


def get_installed_packages() -> dict[str, str]:
    """
    Return {lowercase_package_name: version} for every package
    currently visible to the active Python interpreter.

    Tries importlib.metadata first (accurate, no subprocess),
    falls back to parsing `pip list --format=json`.
    """
    try:
        import importlib.metadata as meta
        result: dict[str, str] = {}
        for dist in meta.distributions():
            name = dist.metadata.get("Name")
            ver  = dist.metadata.get("Version")
            if name:
                result[name.lower()] = ver or "unknown"
        if result:
            return result
    except Exception:
        pass

    # Fallback
    try:
        r = subprocess.run(
            [sys.executable, "-m", "pip", "list", "--format=json"],
            capture_output=True, text=True, timeout=30
        )
        if r.returncode == 0:
            pkgs = json.loads(r.stdout)
            return {p["name"].lower(): p["version"] for p in pkgs}
    except Exception:
        pass

    return {}


def normalize_requirement(req: str) -> str:
    """
    Strip inline comments, version specifiers, and extras from a
    requirement string, then resolve any known import-name aliases.

    Examples:
        "pandas>=1.5"       -> "pandas"
        "bs4"               -> "beautifulsoup4"
        "PIL"               -> "pillow"
        "requests  # HTTP"  -> "requests"
    """
    # Strip inline comment first
    req = req.split('#')[0].strip()
    if not req:
        return ""
    name = re.split(r'[>=<!~\[\s@;]', req)[0].strip()
    return _IMPORT_TO_PIP.get(name, name).lower()


def check_requirements(
    requirements: list[str],
    installed:    dict[str, str],
) -> tuple[list[str], list[str]]:
    """
    Split requirements into (satisfied, missing) lists.
    'installed' should come from get_installed_packages().
    """
    satisfied: list[str] = []
    missing:   list[str] = []
    for req in requirements:
        norm = normalize_requirement(req)
        if not norm:
            continue
        if norm in installed:
            satisfied.append(req)
        else:
            missing.append(req)
    return satisfied, missing


# ===------------------------======------------------------===
#                      CONFIG PERSISTENCE
# ===------------------------======------------------------===

def load_config(config_path: Path) -> dict:
    """
    Load the JSON config from disk.
    Returns an empty dict on any error so callers always get a dict.

    The config stores only local filesystem paths and timestamps.
    No credentials, tokens, or personal information are ever written.
    """
    try:
        if config_path.exists():
            with open(config_path) as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
    except (json.JSONDecodeError, OSError, ValueError):
        pass
    return {}


def save_config(config_path: Path, config: dict) -> bool:
    """
    Write config to disk. Returns True on success, False on failure.
    A save failure is non-fatal — it only means the next run will not
    benefit from the cached environment info.
    """
    try:
        config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(config_path, "w") as f:
            json.dump(config, f, indent=2)
        return True
    except OSError:
        return False


# ===------------------------======------------------------===
#                      VENV MANAGEMENT
# ===------------------------======------------------------===

def create_venv(venv_path: Path) -> tuple[bool, str]:
    """
    Create a new virtual environment at venv_path.
    Returns (success, error_message).
    """
    try:
        subprocess.run(
            [sys.executable, "-m", "venv", str(venv_path)],
            check=True, capture_output=True, text=True
        )
        return True, ""
    except subprocess.CalledProcessError as e:
        return False, (e.stderr or "").strip()
    except FileNotFoundError:
        return False, f"Python executable not found: {sys.executable}"


def get_venv_python(venv_path: Path, os_info: dict) -> Path:
    """Return the path to the Python executable inside a given venv."""
    if os_info["is_windows"]:
        return venv_path / "Scripts" / "python.exe"
    return venv_path / "bin" / "python"


def install_packages(
    python_exe:   Path,
    packages:     list[str],
    break_system: bool = False,
) -> tuple[bool, str]:
    """
    Run pip install for the given packages using the specified Python binary.

    All package names are validated against the allowlist regex before
    the subprocess is invoked. If any name fails, the call is aborted —
    a name that cannot be represented as a legitimate PyPI identifier
    should never reach pip.

    break_system:
        Appends --break-system-packages. Needed on newer Debian/Ubuntu
        where pip is gated by the OS package manager. Safe to include
        on other systems; pip silently ignores it there.
        Use the system package manager or a venv in preference.

    Note on --upgrade:
        Included so that partial installs from a previous interrupted
        run do not leave the user with a stale version. If your parent
        program requires pinned versions, pass them as version specifiers
        in the requirements list (e.g. "pandas==1.5.3").

    Returns (success, pip_output).
    """
    # Validate all names before touching any subprocess.
    for pkg in packages:
        bare = re.split(r'[>=<!~\[\s@;]', pkg.split('#')[0].strip())[0].strip()
        if bare and not _validate_package_name(bare):
            return False, (
                f"Rejected package name that failed validation: {pkg!r}\n"
                f"Only standard PyPI package names are accepted."
            )

    cmd = [str(python_exe), "-m", "pip", "install", "--upgrade"] + packages
    if break_system:
        cmd.append("--break-system-packages")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
        output = (result.stdout + "\n" + result.stderr).strip()
        return result.returncode == 0, output
    except PermissionError as e:
        return False, f"Permission denied: {e}"
    except FileNotFoundError:
        return False, f"Python executable not found: {python_exe}"
    except Exception as e:
        return False, str(e)


# ===------------------------======------------------------===
#                      SYSTEM PACKAGE MANAGER
# ===------------------------======------------------------===

def detect_system_package_manager(os_info: dict) -> Optional[str]:
    """
    Return the name of the available system package manager, or None.
    Returns one of: "apt", "dnf", "pacman", "zypper", "brew", or None.
    Always returns None on Windows.
    """
    if os_info["is_windows"]:
        return None

    managers = {
        "apt":    "apt-get",
        "dnf":    "dnf",
        "pacman": "pacman",
        "zypper": "zypper",
        "brew":   "brew",
    }
    for name, binary in managers.items():
        if shutil.which(binary):
            return name
    return None


def resolve_system_pkg_names(
    pip_packages: list[str],
    manager:      str,
) -> tuple[list[tuple[str, str]], list[str]]:
    """
    For a list of pip package names and a detected package manager,
    return:
      resolvable   — list of (pip_name, system_name) pairs
      unresolvable — pip names with no known system package equivalent
    """
    mapping       = _SYSTEM_PKG_NAMES.get(manager, {})
    resolvable:   list[tuple[str, str]] = []
    unresolvable: list[str]             = []

    for pkg in pip_packages:
        pip_name    = normalize_requirement(pkg)
        system_name = mapping.get(pip_name)
        if system_name:
            resolvable.append((pip_name, system_name))
        else:
            unresolvable.append(pkg)

    return resolvable, unresolvable


def install_via_system_manager(
    manager:      str,
    system_names: list[str],
    os_info:      dict,
) -> tuple[bool, str]:
    """
    Run the system package manager to install the given packages.

    All system package names are validated against an allowlist regex
    before being passed to any subprocess (defence in depth — they
    originate from our own hardcoded dict, but we validate regardless).

    Requires sudo on Linux; brew on macOS does not use sudo.
    Returns (success, combined_output).
    """
    # Validate system package names before passing to subprocess.
    valid, rejected = _validate_system_package_names(system_names)
    if rejected:
        return False, (
            f"Rejected system package names that failed validation: {rejected}\n"
            f"This should not happen — please file a bug report."
        )
    if not valid:
        return False, "No valid system package names to install."

    if manager == "apt":
        subprocess.run(
            ["sudo", "apt-get", "update", "-qq"],
            capture_output=True, text=True
        )
        cmd = ["sudo", "apt-get", "install", "-y"] + valid

    elif manager == "dnf":
        cmd = ["sudo", "dnf", "install", "-y"] + valid

    elif manager == "pacman":
        cmd = ["sudo", "pacman", "-S", "--noconfirm"] + valid

    elif manager == "zypper":
        cmd = ["sudo", "zypper", "install", "-y"] + valid

    elif manager == "brew":
        cmd = ["brew", "install"] + valid

    else:
        return False, f"Unsupported package manager: {manager!r}"

    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
        output = (result.stdout + "\n" + result.stderr).strip()
        return result.returncode == 0, output
    except PermissionError as e:
        return False, f"Permission denied: {e}"
    except FileNotFoundError:
        return False, f"Could not find '{cmd[0]}' — is it installed and on PATH?"
    except Exception as e:
        return False, str(e)


# ===------------------------======------------------------===
#                      CONSOLE UI HELPERS
# ===------------------------======------------------------===
# Kept minimal and dependency-free. This module must be runnable
# before any external packages are installed.

_WIDTH = 64


def _hr():
    print("─" * _WIDTH)


def _header(text: str):
    print()
    _hr()
    print(f"  {text}")
    _hr()


def _info(label: str, value: object, indent: int = 2):
    pad = " " * indent
    print(f"{pad}· {label:<26} {value}")


def _ok(msg: str):
    print(f"  ✓ {msg}")


def _warn(msg: str):
    print(f"  ⚠  {msg}")


def _err(msg: str):
    print(f"  ✗ {msg}")


def _ask(prompt: str, choices: list[str], default: Optional[str] = None) -> str:
    """
    Present a validated prompt and return the user's choice.
    The default option (if given) is shown in uppercase.
    Loops until a valid choice is entered.
    Handles EOFError (stdin closed / piped input ended) gracefully.
    """
    display       = "/".join(c.upper() if c == default else c for c in choices)
    choices_lower = [c.lower() for c in choices]
    while True:
        try:
            raw = input(f"  {prompt} [{display}]: ").strip().lower()
        except EOFError:
            # stdin was closed — treat as default or first option.
            return (default or choices[0]).lower()
        if not raw and default:
            return default.lower()
        if raw in choices_lower:
            return raw
        print(f"  Please enter one of: {', '.join(choices)}")


def _ask_str(prompt: str, default: Optional[str] = None) -> str:
    suffix = f" [{default}]" if default else ""
    try:
        raw = input(f"  {prompt}{suffix}: ").strip()
    except EOFError:
        return default or ""
    return raw if raw else (default or "")


# ===------------------------======------------------------===
#                      INTERNAL HELPERS
# ===------------------------======------------------------===

def _timestamp() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _system_snapshot(os_info: dict, env_info: dict, hw_info: dict) -> dict:
    """Bundle all system info into a single dict for the return payload."""
    return {"os": os_info, "env": env_info, "hardware": hw_info}


def _error_return(
    code:     ErrorCode,
    os_info:  dict,
    env_info: dict,
    hw_info:  dict,
    **extra,
) -> tuple[str, dict]:
    payload: dict = {
        "error_code": code.value,
        "system":     _system_snapshot(os_info, env_info, hw_info),
    }
    payload.update(extra)
    return PACKAGES_ERROR, payload


def _ok_return(
    os_info:  dict,
    env_info: dict,
    hw_info:  dict,
    **extra,
) -> tuple[str, dict]:
    payload: dict = {
        "system": _system_snapshot(os_info, env_info, hw_info),
    }
    payload.update(extra)
    return PACKAGES_OK, payload


def _save_config_warn(config_path: Path, config: dict) -> None:
    """Save config and emit a non-fatal warning if it fails."""
    if not save_config(config_path, config):
        _warn(
            f"Could not write config to:\n"
            f"    {config_path}\n"
            f"  The next run will not remember this environment."
        )


# ===------------------------======------------------------===
#                        DECISION TREE
# ===------------------------======------------------------===

def _handle_in_venv(
    missing:     list[str],
    os_info:     dict,
    env_info:    dict,
    hw_info:     dict,
    config:      dict,
    config_path: Path,
) -> tuple[str, dict]:
    """
    We are inside a venv (or conda env) but some packages are absent.
    Offer to install them into the current environment.
    """
    print(f"\n  Active environment: {sys.prefix}")
    print()

    if not _check_disk_space():
        _err(
            f"Less than {MIN_INSTALL_DISK_GB} GB of free disk space. "
            f"Cannot safely attempt an install."
        )
        return _error_return(
            ErrorCode.LOW_DISK_SPACE, os_info, env_info, hw_info, missing=missing
        )

    choice = _ask(
        "Install missing packages into this environment?",
        choices=["yes", "no"],
        default="yes",
    )
    if choice == "no":
        return _error_return(
            ErrorCode.USER_CANCELLED, os_info, env_info, hw_info, missing=missing
        )

    print(f"\n  Installing: {', '.join(missing)}")
    success, output = install_packages(Path(sys.executable), missing)

    if success:
        _ok("Installation complete.")
        _save_config_warn(config_path, {
            **config,
            "last_check":        _timestamp(),
            "venv_path":         sys.prefix,
            "python_executable": sys.executable,
        })
        return _ok_return(os_info, env_info, hw_info, installed_now=missing)

    if "permission" in output.lower() or "access denied" in output.lower():
        _err("Permission denied during install.")
        print(f"\n  pip output:\n{output}")
        return _error_return(
            ErrorCode.PERMISSION_DENIED,
            os_info, env_info, hw_info,
            missing=missing, pip_output=output,
        )

    _err("Installation failed.")
    print(f"\n  pip output:\n{output}")
    return _error_return(
        ErrorCode.INSTALL_FAILED,
        os_info, env_info, hw_info,
        missing=missing, pip_output=output,
    )


def _handle_system_python(
    missing:     list[str],
    os_info:     dict,
    env_info:    dict,
    hw_info:     dict,
    config:      dict,
    config_path: Path,
) -> tuple[str, dict]:
    """
    We are on system Python (no active venv) and packages are missing.
    Present up to four options depending on what the OS supports.

    The menu is built dynamically — option numbers stay sequential
    regardless of which options are present on this system.
    """
    print("  You are not inside a virtual environment.")
    print()

    manager        = detect_system_package_manager(os_info)
    show_sys_mgr   = manager is not None
    show_break_sys = not os_info["is_mac"]  # brew is the macOS answer

    options: list[tuple[str, str]] = []

    if show_sys_mgr:
        mgr_label = {
            "apt":    "apt-get  (Debian/Ubuntu — python3-<package>)",
            "dnf":    "dnf      (Fedora/RHEL   — python3-<package>)",
            "pacman": "pacman   (Arch/Manjaro  — python-<package>)",
            "zypper": "zypper   (openSUSE      — python3-<package>)",
            "brew":   "brew     (macOS         — installs into Homebrew Python)",
        }.get(manager, manager)
        options.append(("sys_mgr", mgr_label))

    if show_break_sys:
        options.append(("break_sys",
            "pip --break-system-packages  (bypasses OS restrictions)"))

    options.append(("venv",
        "Create a virtual environment  (isolated, requires activation)"))
    options.append(("cancel", "Cancel"))

    print("  How would you like to install the missing packages?\n")
    for i, (key, label) in enumerate(options, start=1):
        print(f"    [{i}]  {label}")
        if key == "sys_mgr":
            print("         Installs distro-maintained packages into system Python.")
            print("         Best for shared/dedicated machines (labs, servers, kiosks).")
            print("         Note: not all packages may be available in system repos.")
        elif key == "break_sys":
            print("         Uses pip directly. Bypasses the OS package manager guard.")
            print("         Fine for personal machines; avoid on managed systems.")
        elif key == "venv":
            print("         Safest option. Packages are isolated from system Python.")
            print("         You will need to activate the venv before re-running.")
        print()

    valid_nums = [str(i) for i in range(1, len(options) + 1)]
    choice_num = _ask("Choose", choices=valid_nums, default=str(len(options)))
    chosen_key = options[int(choice_num) - 1][0]

    if chosen_key == "cancel":
        return _error_return(
            ErrorCode.USER_CANCELLED, os_info, env_info, hw_info, missing=missing
        )

    if chosen_key == "venv":
        return _create_and_install_venv(
            missing, os_info, env_info, hw_info, config, config_path
        )

    if chosen_key == "break_sys":
        if not _check_disk_space():
            _err(f"Less than {MIN_INSTALL_DISK_GB} GB free. Cannot install.")
            return _error_return(
                ErrorCode.LOW_DISK_SPACE, os_info, env_info, hw_info, missing=missing
            )
        print(f"\n  Installing via pip: {', '.join(missing)}")
        success, output = install_packages(
            Path(sys.executable), missing, break_system=True
        )
        if success:
            _ok("Installation complete.")
            _save_config_warn(config_path, {
                **config,
                "last_check":        _timestamp(),
                "install_mode":      "system_pip",
                "python_executable": sys.executable,
            })
            return _ok_return(
                os_info, env_info, hw_info,
                install_mode="system_pip", installed_now=missing,
            )
        _err("pip install failed.")
        print(f"\n  pip output:\n{output}")
        return _error_return(
            ErrorCode.INSTALL_FAILED,
            os_info, env_info, hw_info,
            missing=missing, pip_output=output,
        )

    if chosen_key == "sys_mgr":
        return _handle_system_manager_install(
            missing, manager, os_info, env_info, hw_info, config, config_path
        )

    # Should never reach here.
    return _error_return(
        ErrorCode.UNKNOWN, os_info, env_info, hw_info, missing=missing
    )


def _handle_system_manager_install(
    missing:     list[str],
    manager:     str,
    os_info:     dict,
    env_info:    dict,
    hw_info:     dict,
    config:      dict,
    config_path: Path,
) -> tuple[str, dict]:
    """
    Install missing packages using the system package manager.
    If some packages have no known system equivalent, offer to handle
    the remainder via pip or a venv. If the install itself fails,
    offer the same fallback.
    """
    resolvable, unresolvable = resolve_system_pkg_names(missing, manager)
    system_names = [sn for (_, sn) in resolvable]
    pip_names    = [pn for (pn, _) in resolvable]

    if unresolvable:
        _warn(
            f"The following packages have no known {manager} equivalent\n"
            f"  and will need a separate install step:"
        )
        for pkg in unresolvable:
            print(f"      - {pkg}")
        print()

    if not resolvable:
        print(
            f"  None of the missing packages are available through {manager}.\n"
            f"  Falling back to alternative install options.\n"
        )
        return _handle_remainder_via_pip_or_venv(
            missing, os_info, env_info, hw_info, config, config_path
        )

    if not _check_disk_space():
        _err(f"Less than {MIN_INSTALL_DISK_GB} GB free. Cannot install.")
        return _error_return(
            ErrorCode.LOW_DISK_SPACE, os_info, env_info, hw_info, missing=missing
        )

    print("  The following system packages will be installed:\n")
    for pip_name, sys_name in resolvable:
        print(f"      {sys_name:<35}  <- {pip_name}")
    print()

    confirm = _ask(
        "Proceed? (this may prompt for your sudo password)",
        choices=["yes", "no"],
        default="yes",
    )
    if confirm == "no":
        return _error_return(
            ErrorCode.USER_CANCELLED, os_info, env_info, hw_info, missing=missing
        )

    print()
    success, output = install_via_system_manager(manager, system_names, os_info)

    if not success:
        _err(f"{manager} install failed.")
        print(f"\n  Output:\n{output}\n")
        print("  Would you like to try an alternative install method?\n")
        fallback = _ask(
            "Choose a fallback",
            choices=["pip", "venv", "cancel"],
            default="cancel",
        )
        if fallback == "cancel":
            return _error_return(
                ErrorCode.INSTALL_FAILED,
                os_info, env_info, hw_info,
                missing=missing, system_output=output,
            )
        return _handle_remainder_via_pip_or_venv(
            pip_names, os_info, env_info, hw_info, config, config_path,
            force=fallback,
        )

    _ok("System package install complete.")

    remainder_status: str  = PACKAGES_OK
    remainder_info:   dict = {}

    if unresolvable:
        _header(f"Remaining Packages  ({len(unresolvable)})")
        print(
            "  These packages were not available via the system package\n"
            "  manager. Choose how to handle them:\n"
        )
        remainder_status, remainder_info = _handle_remainder_via_pip_or_venv(
            unresolvable, os_info, env_info, hw_info, config, config_path
        )

    _save_config_warn(config_path, {
        **config,
        "last_check":        _timestamp(),
        "install_mode":      f"system_manager:{manager}",
        "python_executable": sys.executable,
    })

    if remainder_status == PACKAGES_ERROR:
        return _error_return(
            ErrorCode(remainder_info.get("error_code", ErrorCode.UNKNOWN.value)),
            os_info, env_info, hw_info,
            installed_via_manager=pip_names,
            failed_remainder=unresolvable,
            **{k: v for k, v in remainder_info.items()
               if k not in ("system", "error_code")}
        )

    return _ok_return(
        os_info, env_info, hw_info,
        install_mode          = f"system_manager:{manager}",
        installed_via_manager = pip_names,
        installed_remainder   = unresolvable,
        **{k: v for k, v in remainder_info.items() if k != "system"}
    )


def _handle_remainder_via_pip_or_venv(
    packages:    list[str],
    os_info:     dict,
    env_info:    dict,
    hw_info:     dict,
    config:      dict,
    config_path: Path,
    force:       Optional[str] = None,  # "pip" | "venv" | "cancel" | None
) -> tuple[str, dict]:
    """
    Sub-menu for packages that could not be handled by the system
    package manager. Offers pip --break-system-packages or venv.
    'force' skips the menu and goes directly to that method.
    """
    if force is None:
        print("    [1]  pip --break-system-packages")
        print("    [2]  Create a virtual environment")
        print("    [3]  Cancel\n")
        c = _ask("Choose", choices=["1", "2", "3"], default="3")
        force = {"1": "pip", "2": "venv", "3": "cancel"}.get(c, "cancel")

    if force == "cancel":
        return _error_return(
            ErrorCode.USER_CANCELLED, os_info, env_info, hw_info, missing=packages
        )

    if force == "pip":
        if not _check_disk_space():
            _err(f"Less than {MIN_INSTALL_DISK_GB} GB free. Cannot install.")
            return _error_return(
                ErrorCode.LOW_DISK_SPACE, os_info, env_info, hw_info, missing=packages
            )
        print(f"\n  Installing via pip: {', '.join(packages)}")
        success, output = install_packages(
            Path(sys.executable), packages, break_system=True
        )
        if success:
            _ok("pip install complete.")
            return _ok_return(os_info, env_info, hw_info, installed_now=packages)
        _err("pip install failed.")
        print(f"\n  pip output:\n{output}")
        return _error_return(
            ErrorCode.INSTALL_FAILED,
            os_info, env_info, hw_info,
            missing=packages, pip_output=output,
        )

    # force == "venv"
    return _create_and_install_venv(
        packages, os_info, env_info, hw_info, config, config_path
    )


def _create_and_install_venv(
    missing:     list[str],
    os_info:     dict,
    env_info:    dict,
    hw_info:     dict,
    config:      dict,
    config_path: Path,
) -> tuple[str, dict]:
    """
    Create a new venv (or reuse an existing one), install packages,
    and return with requires_relaunch=True so the parent knows it must
    re-run inside the new venv.

    The venv name is validated and sanitized before any Path operation
    to prevent path traversal attacks.
    """
    print()

    # ── Get and validate venv name ────────────────────────────────
    while True:
        raw_name  = _ask_str("Name for the new virtual environment", default=".venv")
        venv_name = _sanitize_venv_name(raw_name)
        if venv_name:
            break
        _err(
            f"Invalid name '{raw_name}'.\n"
            f"  Use only letters, numbers, hyphens, underscores, and dots.\n"
            f"  Path separators and '..' are not allowed."
        )

    venv_path = config_path.parent / venv_name

    # ── Handle existing directory ─────────────────────────────────
    if venv_path.exists():
        _warn(f"'{venv_path}' already exists.")
        reuse = _ask(
            "Reuse it (yes), delete and recreate (no), or cancel?",
            choices=["yes", "no", "cancel"],
            default="yes",
        )
        if reuse == "cancel":
            return _error_return(
                ErrorCode.USER_CANCELLED, os_info, env_info, hw_info, missing=missing
            )
        if reuse == "no":
            try:
                shutil.rmtree(venv_path)
                print(f"  Removed '{venv_path}'.")
            except OSError as e:
                _err(f"Could not remove '{venv_path}': {e}")
                return _error_return(
                    ErrorCode.PERMISSION_DENIED,
                    os_info, env_info, hw_info,
                    missing=missing, error_detail=str(e),
                )

    # ── Create venv if it doesn't exist ──────────────────────────
    if not venv_path.exists():
        if not _check_disk_space():
            _err(f"Less than {MIN_INSTALL_DISK_GB} GB free. Cannot create venv.")
            return _error_return(
                ErrorCode.LOW_DISK_SPACE, os_info, env_info, hw_info, missing=missing
            )
        print(f"\n  Creating virtual environment at:\n    {venv_path}")
        success, err = create_venv(venv_path)
        if not success:
            _err("Failed to create virtual environment.")
            print(f"\n  {err}")
            return _error_return(
                ErrorCode.VENV_CREATE_FAIL,
                os_info, env_info, hw_info,
                missing=missing, error_detail=err,
            )
        _ok("Virtual environment created.")

    # ── Install packages into the new venv ────────────────────────
    venv_python = get_venv_python(venv_path, os_info)
    print(f"\n  Installing packages: {', '.join(missing)}")
    success, output = install_packages(venv_python, missing)

    if not success:
        _err("Package installation failed.")
        print(f"\n  pip output:\n{output}")
        return _error_return(
            ErrorCode.INSTALL_FAILED,
            os_info, env_info, hw_info,
            missing=missing, pip_output=output,
        )

    _ok("Packages installed.")

    # ── Build activation hint ─────────────────────────────────────
    if os_info["is_windows"]:
        activate_hint = str(venv_path / "Scripts" / "activate.bat")
    else:
        activate_hint = f"source {venv_path / 'bin' / 'activate'}"

    # ── Persist config ────────────────────────────────────────────
    venv_resolved = venv_path.resolve()
    _save_config_warn(config_path, {
        **config,
        "last_check":  _timestamp(),
        "install_mode": "venv",
        "venv_path":   str(venv_resolved),
        "venv_python": str(get_venv_python(venv_resolved, os_info)),
    })

    # ── Relaunch notice ───────────────────────────────────────────
    # The currently running process is system Python. Packages were
    # installed into a different Python inside the new venv. They are
    # NOT importable from this process. The parent must check
    # info["requires_relaunch"] and guide the user accordingly.
    print()
    print("  " + "─" * 60)
    print("  ACTION REQUIRED")
    print("  Packages were installed into the new venv, but you need")
    print("  to activate it before re-running the script:")
    print()
    print(f"    {activate_hint}")
    print(f"    python <your_script>.py")
    print()

    return _ok_return(
        os_info, env_info, hw_info,
        install_mode      = "venv",
        venv_path         = str(venv_resolved),
        venv_python       = str(get_venv_python(venv_resolved, os_info)),
        installed_now     = missing,
        requires_relaunch = True,       # <- Parent MUST check this
        activate_hint     = activate_hint,
    )


# ===------------------------======------------------------===
#                        MAIN ENTRY POINT
# ===------------------------======------------------------===

def check_dependencies(
    requirements: list[str],
    config_path:  Optional[Path] = None,
    silent:       bool = False,
) -> tuple[str, dict]:
    """
    The only function you need to call from your parent program.

    Args:
        requirements:
            List of pip package names or specifiers.
            e.g. ["pandas>=1.5", "matplotlib", "scipy"]
            Accepts import-name aliases (e.g. "bs4", "cv2", "PIL").
            Accepts inline comments (e.g. "requests  # HTTP client").

            All requirements are validated before any subprocess call.
            Pip flags, URLs, and local paths are rejected. Only standard
            PyPI package names are accepted by design — this module is
            not intended for VCS or local installs.

        config_path:
            Where to read/write the JSON config file.
            Defaults to .packwarden_config.json next to the calling
            script. Pass an explicit path for a custom config directory.

        silent:
            If True, skip all interactive prompts. Any missing packages
            return PACKAGES_ERROR immediately. Use in CI/CD contexts.

    Returns:
        (status, info)

        status:
            PACKAGES_OK    — all packages are importable
            PACKAGES_ERROR — something went wrong or user cancelled

        info always contains:
            "system"            OS, env, and hardware snapshot

        On error, info also contains:
            "error_code"        ErrorCode.value string
            "missing"           packages that could not be installed
            "pip_output"        pip stderr/stdout if install was tried

        On PACKAGES_OK after a fresh venv install, info also contains:
            "requires_relaunch" True — parent MUST relaunch in the venv
            "activate_hint"     the activation command to show the user
            "venv_path"         path to the new venv
    """

    # ── Resolve config path safely ────────────────────────────────
    if config_path is None:
        try:
            # sys.argv[0] can be empty string in interactive Python,
            # '-c' when running with python -c, or a full path normally.
            argv0      = sys.argv[0] if sys.argv and sys.argv[0] else ""
            script_dir = (
                Path(argv0).parent.resolve()
                if argv0 and argv0 not in ("-c", "-")
                else Path.cwd()
            )
        except (IndexError, ValueError, OSError):
            script_dir = Path.cwd()
        config_path = script_dir / DEFAULT_CONFIG_FILENAME

    config   = load_config(config_path)
    os_info  = detect_os()
    env_info = detect_python_env()
    hw_info  = detect_hardware()

    # ── Validate requirements before doing anything else ──────────
    if requirements:
        safe, rejected = _validate_requirements(requirements)
        if rejected:
            if not silent:
                _header("Requirements Validation Warning")
                _warn(
                    "The following entries were rejected and will not be installed:"
                )
                for r in rejected:
                    print(f"      {r!r}")
                print()
                print(
                    "  Rejected entries may be pip flags, URLs, local paths,\n"
                    "  or names that do not match PyPI naming rules.\n"
                    "  This module is designed for standard PyPI packages only."
                )
                print()
            if not safe:
                # Everything was rejected — nothing safe to install.
                return _error_return(
                    ErrorCode.INVALID_REQUIREMENT,
                    os_info, env_info, hw_info,
                    rejected=rejected,
                )
        requirements = safe

    if not requirements:
        if not silent:
            _header("Dependency Manager")
            _warn("No requirements were provided. Nothing to check.")
        return _ok_return(os_info, env_info, hw_info, already_installed=[])

    # ── Check pip is available ────────────────────────────────────
    pip_ok, pip_info = _check_pip_available()
    if not pip_ok:
        if not silent:
            _header("Dependency Manager — Error")
            _err("pip is not available for this Python interpreter.")
            print(f"\n  {pip_info}")
            print(
                f"\n  Python:  {sys.executable}\n"
                f"  Try:     {sys.executable} -m ensurepip --upgrade"
            )
        return _error_return(
            ErrorCode.PIP_UNAVAILABLE,
            os_info, env_info, hw_info,
            pip_error=pip_info,
        )

    # ── Print system banner ───────────────────────────────────────
    if not silent:
        _header("Dependency Manager — System Check")

        gpu_names = ", ".join(g.get("name", "?") for g in hw_info["gpu"])
        env_label = (
            "venv"          if env_info["in_venv"]  else
            "conda"         if env_info["in_conda"] else
            "system Python"
        )

        _info("OS",          f"{os_info['os']} {os_info['os_release']}")
        _info("Python",      env_info["python_version"])
        _info("Executable",  env_info["python_executable"])
        _info("Environment", env_label)
        _info("CPU",         f"{hw_info['cpu_name']} ({hw_info['cpu_count']} cores)")
        _info("RAM",         f"{hw_info['ram_gb']} GB")
        _info("GPU",         gpu_names)
        _info("Disk Free",   f"{hw_info['disk_free_gb']} GB")

    # ── Environment confusion check ───────────────────────────────
    confusion = detect_environment_confusion(env_info, config)
    if confusion["confused"] and not silent:
        _header("Environment Mismatch Detected")
        for reason in confusion["reasons"]:
            print()
            for line in reason.splitlines():
                print(f"  {line}")
        print()
        _warn(
            "This may mean packages from a previous setup are not visible\n"
            "  to the current Python. Proceeding could give misleading results."
        )
        print()
        choice = _ask(
            "Continue with the current Python anyway?",
            choices=["yes", "no"],
            default="no",
        )
        if choice == "no":
            return _error_return(
                ErrorCode.ENV_CONFUSED,
                os_info, env_info, hw_info,
                reasons=confusion["reasons"],
            )

    # ── Check installed packages ──────────────────────────────────
    installed          = get_installed_packages()
    satisfied, missing = check_requirements(requirements, installed)

    if not silent:
        _header("Package Status")
        for pkg in satisfied:
            ver = installed.get(normalize_requirement(pkg), "?")
            print(f"  ✓  {pkg:<35} {ver}")
        for pkg in missing:
            print(f"  ✗  {pkg}")

    # ── All present — success ─────────────────────────────────────
    if not missing:
        if not silent:
            print()
            _ok("All required packages are present.")
        _save_config_warn(config_path, {
            **config,
            "last_check":        _timestamp(),
            "venv_path":         sys.prefix,
            "python_executable": sys.executable,
        })
        return _ok_return(os_info, env_info, hw_info, already_installed=satisfied)

    # ── Silent mode — fail fast ───────────────────────────────────
    if silent:
        return _error_return(
            ErrorCode.INSTALL_FAILED,
            os_info, env_info, hw_info,
            missing=missing,
            reason="silent=True; cannot prompt for install",
        )

    # ── Route to the correct install handler ──────────────────────
    _header(f"Missing Packages  ({len(missing)})")
    for pkg in missing:
        print(f"    - {pkg}")
    print()

    if env_info["in_venv"] or env_info["in_conda"]:
        return _handle_in_venv(
            missing, os_info, env_info, hw_info, config, config_path
        )
    return _handle_system_python(
        missing, os_info, env_info, hw_info, config, config_path
    )


# ===------------------------======------------------------===
#                        STANDALONE ENTRY
# ===------------------------======------------------------===

def _cli_entry() -> None:
    """
    Entry point for the `packwarden` console script installed by pip.

    pyproject.toml points to this function:
        [project.scripts]
        packwarden = "packwarden.packwarden:_cli_entry"

    This wrapper exists so that the argparse + run logic can be triggered
    both by `python packwarden.py` (the __main__ block below) and by
    the `packwarden` shell command that pip installs.
    """
    import argparse

    parser = argparse.ArgumentParser(
        prog="packwarden",
        description=(
            "packwarden — standalone diagnostic and dependency install mode.\n"
            "Run with no package arguments to dump a system info JSON."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "packages", nargs="*",
        help="Package names to check/install.",
    )
    parser.add_argument(
        "--requirements", "-r",
        metavar="FILE",
        help="Path to a requirements.txt file.",
    )
    parser.add_argument(
        "--config", "-c",
        metavar="FILE",
        help="Path to the packwarden JSON config file.",
    )
    parser.add_argument(
        "--silent", action="store_true",
        help="Non-interactive mode. Exits with code 1 if packages are missing.",
    )
    parser.add_argument(
        "--version", action="version",
        version=f"packwarden {__version__}",
    )
    args = parser.parse_args()

    reqs: list[str] = list(args.packages)

    if args.requirements:
        req_path = Path(args.requirements)
        if not req_path.exists():
            print(f"Error: requirements file not found: {req_path}", file=sys.stderr)
            sys.exit(1)
        try:
            with open(req_path) as f:
                file_lines = [
                    line.split('#')[0].strip()
                    for line in f
                    if line.split('#')[0].strip()
                ]
            reqs += file_lines
        except OSError as e:
            print(f"Error reading requirements file: {e}", file=sys.stderr)
            sys.exit(1)

    cfg_path = Path(args.config) if args.config else None

    if not reqs:
        print(f"\npackwarden {__version__} — system diagnostic\n")
        os_i  = detect_os()
        env_i = detect_python_env()
        hw_i  = detect_hardware()
        print(json.dumps(_system_snapshot(os_i, env_i, hw_i), indent=2))
        sys.exit(0)

    status, info = check_dependencies(
        reqs,
        config_path=cfg_path,
        silent=args.silent,
    )

    print()
    _hr()
    print(f"  Final status: {status}")
    if status == PACKAGES_ERROR:
        print(f"  Error code:   {info.get('error_code', 'unknown')}")
        _hr()
        sys.exit(1)

    if info.get("requires_relaunch"):
        print("  NOTE: Activate your venv before re-running:")
        print(f"    {info['activate_hint']}")
    _hr()
    sys.exit(0)


if __name__ == "__main__":
    _cli_entry()