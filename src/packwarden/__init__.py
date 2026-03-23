"""
packwarden
===========
A self-contained, drop-in Python dependency management module.

Typical usage:

    from packwarden import check_dependencies, PACKAGES_OK, PACKAGES_ERROR

    status, info = check_dependencies(["pandas", "matplotlib", "scipy"])

    if status == PACKAGES_ERROR:
        print(f"Setup failed: {info['error_code']}")
        raise SystemExit(1)

    if info.get("requires_relaunch"):
        print(info["activate_hint"])
        raise SystemExit(0)

    # Safe to import dependencies here.
"""

from packwarden.packwarden import (
    check_dependencies,
    PACKAGES_OK,
    PACKAGES_ERROR,
    ErrorCode,
    # Lower-level helpers — exposed for users who want to
    # call individual detection functions without running
    # the full check_dependencies() flow.
    detect_os,
    detect_python_env,
    detect_hardware,
    detect_environment_confusion,
    detect_system_package_manager,
    get_installed_packages,
    normalize_requirement,
    check_requirements,
    load_config,
    save_config,
    create_venv,
    get_venv_python,
    install_packages,
    install_via_system_manager,
)

from packwarden.packwarden import __version__

__all__ = [
    # Status flags
    "PACKAGES_OK",
    "PACKAGES_ERROR",
    # Error categorisation
    "ErrorCode",
    # Main entry point
    "check_dependencies",
    # Detection helpers
    "detect_os",
    "detect_python_env",
    "detect_hardware",
    "detect_environment_confusion",
    "detect_system_package_manager",
    # Package helpers
    "get_installed_packages",
    "normalize_requirement",
    "check_requirements",
    # Config helpers
    "load_config",
    "save_config",
    # Venv helpers
    "create_venv",
    "get_venv_python",
    # Install helpers
    "install_packages",
    "install_via_system_manager",
    # Metadata
    "__version__",
]