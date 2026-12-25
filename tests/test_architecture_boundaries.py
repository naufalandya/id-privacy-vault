"""AST-based architectural boundary enforcement tests."""

from __future__ import annotations

import ast
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "id_privacy_vault"

FORBIDDEN_DOMAIN_ROOTS = {
    "cryptography",
    "fastapi",
    "pydantic",
    "httpx",
    "uvicorn",
    "os",
    "pathlib",
    "json",
    "io",
    "sqlite3",
    "socket",
    "subprocess",
    "urllib",
    "logging",
    "tempfile",
}


def _collect_imports(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    return imported


def test_domain_layer_has_zero_framework_or_io_imports() -> None:
    """Verify domain layer strictly depends only on pure Python stdlib and itself."""
    domain_dir = SRC_ROOT / "domain"
    py_files = list(domain_dir.rglob("*.py"))
    assert len(py_files) >= 3

    violations: list[str] = []
    for py_file in py_files:
        for mod in _collect_imports(py_file):
            root = mod.split(".")[0]
            if root in FORBIDDEN_DOMAIN_ROOTS:
                violations.append(f"{py_file.name} imports forbidden module '{mod}'")
            if mod.startswith(
                (
                    "id_privacy_vault.application",
                    "id_privacy_vault.infrastructure",
                    "id_privacy_vault.interfaces",
                )
            ):
                violations.append(f"{py_file.name} violates clean architecture by importing '{mod}'")

    assert violations == [], f"Domain boundary violations detected: {violations}"


def test_application_layer_does_not_import_infrastructure_or_interfaces() -> None:
    """Verify application layer depends only on domain abstractions and stdlib."""
    app_dir = SRC_ROOT / "application"
    py_files = list(app_dir.rglob("*.py"))
    assert len(py_files) >= 2

    violations: list[str] = []
    for py_file in py_files:
        for mod in _collect_imports(py_file):
            if mod.startswith(
                (
                    "id_privacy_vault.infrastructure",
                    "id_privacy_vault.interfaces",
                    "fastapi",
                    "pydantic",
                    "cryptography",
                )
            ):
                violations.append(f"{py_file.name} imports disallowed module '{mod}'")

    assert violations == [], f"Application boundary violations detected: {violations}"
