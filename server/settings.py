"""Deployment settings for the platform layer.

Module 2 is configured by scanner.toml, which describes the *target*: which
API is under test and which identities to use. Those values belong in version
control, because a reader of this repository must be able to see exactly what
was scanned.

The platform layer needs a second, different kind of value: a database
password, a host, a port. These describe the machine rather than the
experiment, and a password must never be committed. They are read from the
environment (loaded from a .env file that .gitignore excludes), so the same
code runs unchanged on a laptop, inside Docker, and on a marking machine.

Paths are resolved against the repository root rather than the working
directory, so a command behaves identically whichever folder it is invoked
from.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

#: Repository root. This file is <root>/server/settings.py, so two parents up.
REPO_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Validated deployment settings, read once at start-up.

    Attributes:
        database_url: SQLAlchemy URL for the platform database.
        config_path: Scanner configuration file, relative to the repo root.
        ground_truth_path: Ground-truth manifest, relative to the repo root.
        results_dir: Directory holding scan reports and evidence logs.
        api_host: Interface the API binds to.
        api_port: Port the API listens on.
        api_reload: Whether uvicorn restarts on source changes.
        cors_origins: Comma-separated origins permitted to call the API.
    """

    model_config = SettingsConfigDict(
        env_file=REPO_ROOT / ".env",
        env_file_encoding="utf-8",
        env_prefix="SCANNER_",
        extra="ignore",
    )

    database_url: str = Field(
        description="SQLAlchemy database URL, e.g. postgresql+psycopg://user:pw@host:port/db",
    )
    config_path: Path = Field(default=Path("scanner.toml"))
    ground_truth_path: Path = Field(default=Path("ground_truth.json"))
    results_dir: Path = Field(default=Path("results"))

    # Loopback by default. This API serves a list of exploitable
    # authorization flaws together with the requests that reproduce them, so
    # it defaults to being unreachable from the network, exactly as the
    # testbed and the database do.
    api_host: str = Field(default="127.0.0.1")
    api_port: int = Field(default=8020)
    api_reload: bool = Field(default=True)

    # Not "*". A wildcard would let any page in any browser tab read the
    # findings; the dashboard's own origin is named instead.
    cors_origins: str = Field(default="http://localhost:3000,http://127.0.0.1:3000")

    # The monitor scheduler. On by default: a platform whose stated purpose is
    # near-real-time monitoring should monitor unless told not to. Set
    # SCANNER_SCHEDULER_ENABLED=false to run the API without it, which is what
    # the test suite in step 3.17 does so that tests never launch real scans.
    scheduler_enabled: bool = Field(default=True)
    scheduler_tick_seconds: int = Field(default=5, ge=1, le=300)
    
    def _resolve(self, value: Path) -> Path:
        """Anchor a relative path at the repository root."""
        return value if value.is_absolute() else REPO_ROOT / value

    @property
    def scanner_config_file(self) -> Path:
        return self._resolve(self.config_path)

    @property
    def ground_truth_file(self) -> Path:
        return self._resolve(self.ground_truth_path)

    @property
    def results_directory(self) -> Path:
        return self._resolve(self.results_dir)

    @property
    def cors_origin_list(self) -> list[str]:
        """The permitted origins, as a list.

        Stored as one comma-separated string because that is what an
        environment variable can carry; split here so no caller has to know
        that detail.
        """
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def api_base_url(self) -> str:
        return f"http://{self.api_host}:{self.api_port}"

    @property
    def redacted_database_url(self) -> str:
        """The database URL with its password replaced.

        Printed in place of the real URL for the same reason the evidence log
        redacts Authorization headers: a credential that is never displayed
        cannot be copied into a screenshot, a log file, or a dissertation
        appendix by accident.
        """
        parts = urlsplit(self.database_url)
        if parts.password is None:
            return self.database_url
        host = parts.hostname or ""
        if parts.port is not None:
            host = f"{host}:{parts.port}"
        netloc = f"{parts.username}:***@{host}" if parts.username else host
        return urlunsplit(
            (parts.scheme, netloc, parts.path, parts.query, parts.fragment)
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the settings, loading them on first use.

    Cached so that every module sees the same object and the .env file is read
    once per process rather than once per import.
    """
    return Settings()
