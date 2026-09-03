"""Configuration loading and validation for the scanner engine.

The scanner is driven entirely by a TOML file (default: scanner.toml) so the
same code can be aimed at any target without editing source. Every value is
validated here, at start-up, so that a bad setting produces one readable
message instead of an obscure failure halfway through a scan.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class ConfigError(Exception):
    """Raised when the configuration file is missing, malformed, or invalid."""


@dataclass(frozen=True)
class Identity:
    """One login the scanner can use while testing the target.

    Attributes:
        name: Short label used in reports, e.g. "alice".
        username: Credential sent to the login endpoint.
        password: Credential sent to the login endpoint.
        role: Privilege level as the target understands it, e.g. "user".
        user_id: The identifier the target uses for this account's resources.
    """

    name: str
    username: str
    password: str
    role: str
    user_id: str


@dataclass(frozen=True)
class TargetConfig:
    """Where the API under test lives."""

    base_url: str
    openapi_path: str
    login_path: str

    def url(self, path: str) -> str:
        """Join the base URL with an absolute path such as '/openapi.json'."""
        if not path.startswith("/"):
            path = "/" + path
        return f"{self.base_url}{path}"

    @property
    def openapi_url(self) -> str:
        return self.url(self.openapi_path)

    @property
    def login_url(self) -> str:
        return self.url(self.login_path)


@dataclass(frozen=True)
class AuthConfig:
    """How the target's login endpoint and token scheme behave."""

    username_field: str
    password_field: str
    token_field: str
    header_name: str
    header_template: str
    verify_path: str | None

    def header(self, token: str) -> dict[str, str]:
        """Build the request header that carries a token."""
        return {self.header_name: self.header_template.format(token=token)}


@dataclass(frozen=True)
class CorpusConfig:
    """How the scanner discovers candidate objects and their owners."""

    numeric_probe_start: int
    numeric_probe_count: int
    owner_fields: tuple[str, ...]
    allow_state_changing: bool

    def candidate_ids(self) -> tuple[str, ...]:
        """Identifiers to probe, as strings ready for path substitution."""
        return tuple(
            str(value)
            for value in range(
                self.numeric_probe_start,
                self.numeric_probe_start + self.numeric_probe_count,
            )
        )

    @property
    def probe_range_label(self) -> str:
        last = self.numeric_probe_start + self.numeric_probe_count - 1
        return f"{self.numeric_probe_start}-{last}"

#: Role names treated as privileged when the configuration does not name its
#: own. Declared here rather than inferred from which callers succeed:
#: inferring privilege from success is circular and silently disables BFLA
#: detection entirely, since the unauthorised caller's success would enrol
#: its own role among the roles permitted through.
DEFAULT_PRIVILEGED_ROLES: tuple[str, ...] = (
    "admin",
    "administrator",
    "superuser",
    "root",
)


@dataclass(frozen=True)
class DetectionConfig:
    """Thresholds governing when an observation becomes a reported finding."""

    min_confidence: str
    require_owner_control: bool
    privileged_roles: tuple[str, ...] = DEFAULT_PRIVILEGED_ROLES


@dataclass(frozen=True)
class ScanConfig:
    """How the scanner should behave while probing the target."""

    request_timeout: float
    delay_between_requests: float
    max_retries: int
    output_dir: Path


@dataclass(frozen=True)
class ScannerConfig:
    """The fully validated configuration for one scan run."""

    source_path: Path
    target: TargetConfig
    auth: AuthConfig
    corpus: CorpusConfig
    detection: DetectionConfig
    scan: ScanConfig
    identities: tuple[Identity, ...]

    def identity(self, name: str) -> Identity:
        """Return the identity with the given name.

        Raises:
            KeyError: if no identity with that name is configured.
        """
        for identity in self.identities:
            if identity.name == name:
                return identity
        raise KeyError(f"no identity named {name!r} in {self.source_path}")

    def identity_by_user_id(self, user_id: str) -> Identity | None:
        """Return the identity whose user_id matches, or None."""
        for identity in self.identities:
            if identity.user_id == str(user_id):
                return identity
        return None


def _require_table(data: dict[str, Any], key: str, source: Path) -> dict[str, Any]:
    value = data.get(key)
    if value is None:
        raise ConfigError(f"{source}: missing required section [{key}]")
    if not isinstance(value, dict):
        raise ConfigError(f"{source}: [{key}] must be a section")
    return value


def _require_text(table: dict[str, Any], key: str, section: str, source: Path) -> str:
    value = table.get(key)
    if value is None:
        raise ConfigError(f"{source}: [{section}] is missing required key '{key}'")
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{source}: [{section}] key '{key}' must be a non-empty string")
    return value.strip()


def _optional_text(
    table: dict[str, Any], key: str, section: str, source: Path
) -> str | None:
    """Read an optional string setting. Empty or absent both mean None."""
    value = table.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigError(f"{source}: [{section}] key '{key}' must be a string")
    return value.strip() or None


def _require_number(
    table: dict[str, Any], key: str, section: str, source: Path, minimum: float
) -> float:
    value = table.get(key)
    if value is None:
        raise ConfigError(f"{source}: [{section}] is missing required key '{key}'")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{source}: [{section}] key '{key}' must be a number")
    if value < minimum:
        raise ConfigError(f"{source}: [{section}] key '{key}' must be >= {minimum}")
    return float(value)


def _require_int(
    table: dict[str, Any], key: str, section: str, source: Path, minimum: int
) -> int:
    value = table.get(key)
    if value is None:
        raise ConfigError(f"{source}: [{section}] is missing required key '{key}'")
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{source}: [{section}] key '{key}' must be a whole number")
    if value < minimum:
        raise ConfigError(f"{source}: [{section}] key '{key}' must be >= {minimum}")
    return value


def _require_bool(table: dict[str, Any], key: str, section: str, source: Path) -> bool:
    value = table.get(key)
    if value is None:
        raise ConfigError(f"{source}: [{section}] is missing required key '{key}'")
    if not isinstance(value, bool):
        raise ConfigError(f"{source}: [{section}] key '{key}' must be true or false")
    return value


def _require_string_list(
    table: dict[str, Any], key: str, section: str, source: Path
) -> tuple[str, ...]:
    value = table.get(key)
    if value is None:
        raise ConfigError(f"{source}: [{section}] is missing required key '{key}'")
    if not isinstance(value, list) or not value:
        raise ConfigError(f"{source}: [{section}] key '{key}' must be a non-empty list")
    items: list[str] = []
    for entry in value:
        if not isinstance(entry, str) or not entry.strip():
            raise ConfigError(
                f"{source}: [{section}] key '{key}' must contain only non-empty strings"
            )
        items.append(entry.strip())
    return tuple(items)


def _load_target(data: dict[str, Any], source: Path) -> TargetConfig:
    table = _require_table(data, "target", source)
    base_url = _require_text(table, "base_url", "target", source).rstrip("/")
    if not base_url.startswith(("http://", "https://")):
        raise ConfigError(
            f"{source}: [target] key 'base_url' must start with http:// or https://"
        )
    return TargetConfig(
        base_url=base_url,
        openapi_path=_require_text(table, "openapi_path", "target", source),
        login_path=_require_text(table, "login_path", "target", source),
    )


def _load_auth(data: dict[str, Any], source: Path) -> AuthConfig:
    table = _require_table(data, "auth", source)

    header_template = _require_text(table, "header_template", "auth", source)
    if "{token}" not in header_template:
        raise ConfigError(
            f"{source}: [auth] key 'header_template' must contain the placeholder {{token}}"
        )

    verify_path = _optional_text(table, "verify_path", "auth", source)
    if verify_path is not None and not verify_path.startswith("/"):
        raise ConfigError(f"{source}: [auth] key 'verify_path' must start with '/'")

    return AuthConfig(
        username_field=_require_text(table, "username_field", "auth", source),
        password_field=_require_text(table, "password_field", "auth", source),
        token_field=_require_text(table, "token_field", "auth", source),
        header_name=_require_text(table, "header_name", "auth", source),
        header_template=header_template,
        verify_path=verify_path,
    )


def _load_corpus(data: dict[str, Any], source: Path) -> CorpusConfig:
    table = _require_table(data, "corpus", source)
    return CorpusConfig(
        numeric_probe_start=_require_int(
            table, "numeric_probe_start", "corpus", source, minimum=0
        ),
        numeric_probe_count=_require_int(
            table, "numeric_probe_count", "corpus", source, minimum=1
        ),
        owner_fields=_require_string_list(table, "owner_fields", "corpus", source),
        allow_state_changing=_require_bool(
            table, "allow_state_changing", "corpus", source
        ),
    )

def _load_detection(data: dict[str, Any], source: Path) -> DetectionConfig:
    table = _require_table(data, "detection", source)
    min_confidence = _require_text(table, "min_confidence", "detection", source).lower()
    if min_confidence not in ("high", "medium", "low"):
        raise ConfigError(
            f"{source}: [detection] key 'min_confidence' must be high, medium, or low"
        )

    # Optional. A target whose administrative role is not called "admin"
    # names its own here; absent the key, the documented default applies.
    if "privileged_roles" in table:
        privileged_roles = _require_string_list(
            table, "privileged_roles", "detection", source
        )
    else:
        privileged_roles = DEFAULT_PRIVILEGED_ROLES

    return DetectionConfig(
        min_confidence=min_confidence,
        require_owner_control=_require_bool(
            table, "require_owner_control", "detection", source
        ),
        privileged_roles=privileged_roles,
    )

def _load_scan(data: dict[str, Any], source: Path) -> ScanConfig:
    table = _require_table(data, "scan", source)
    output_dir = Path(_require_text(table, "output_dir", "scan", source))
    if not output_dir.is_absolute():
        output_dir = source.parent / output_dir
    return ScanConfig(
        request_timeout=_require_number(
            table, "request_timeout", "scan", source, minimum=0.1
        ),
        delay_between_requests=_require_number(
            table, "delay_between_requests", "scan", source, minimum=0.0
        ),
        max_retries=_require_int(table, "max_retries", "scan", source, minimum=0),
        output_dir=output_dir,
    )


def _load_identities(data: dict[str, Any], source: Path) -> tuple[Identity, ...]:
    entries = data.get("identities")
    if not isinstance(entries, list) or not entries:
        raise ConfigError(f"{source}: at least one [[identities]] entry is required")

    identities: list[Identity] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise ConfigError(f"{source}: [[identities]] entry #{index} is not a table")
        section = f"identities #{index}"
        identity = Identity(
            name=_require_text(entry, "name", section, source),
            username=_require_text(entry, "username", section, source),
            password=_require_text(entry, "password", section, source),
            role=_require_text(entry, "role", section, source),
            user_id=_require_text(entry, "user_id", section, source),
        )
        if identity.name in seen:
            raise ConfigError(f"{source}: duplicate identity name '{identity.name}'")
        seen.add(identity.name)
        identities.append(identity)

    if len(identities) < 2:
        raise ConfigError(
            f"{source}: cross-identity testing needs at least two [[identities]] entries"
        )
    return tuple(identities)


def load_config(path: str | Path) -> ScannerConfig:
    """Read, validate, and return the scanner configuration.

    Args:
        path: Location of the TOML configuration file.

    Returns:
        A fully validated ScannerConfig.

    Raises:
        ConfigError: if the file is missing, unparsable, or semantically invalid.
    """
    source = Path(path).expanduser().resolve()
    if not source.is_file():
        raise ConfigError(f"configuration file not found: {source}")

    try:
        with source.open("rb") as handle:
            data = tomllib.load(handle)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{source}: invalid TOML syntax - {exc}") from exc

    return ScannerConfig(
        source_path=source,
        target=_load_target(data, source),
        auth=_load_auth(data, source),
        corpus=_load_corpus(data, source),
        detection=_load_detection(data, source),
        scan=_load_scan(data, source),
        identities=_load_identities(data, source),
    )