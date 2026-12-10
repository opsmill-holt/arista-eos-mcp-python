"""Server settings and strict YAML loading."""

from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from pydantic.alias_generators import to_camel
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

Positive = Annotated[int, Field(gt=0)]
Timer = Annotated[int, Field(gt=0, le=2_147_483_647)]
NonEmpty = Annotated[str, Field(min_length=1)]
PrivilegedShow = Literal["show event-monitor"]


class ErrorDetails(BaseModel):
    code: str
    message: str
    path: str | None = Field(default=None, exclude_if=lambda value: value is None)


class AppError(Exception):
    def __init__(self, code: str, message: str, *, path: str | None = None):
        """Record an application error and its optional configuration path."""
        super().__init__(message)
        self.code = code
        self.path = path

    def details(self) -> ErrorDetails:
        """Return the client-visible error details."""
        return ErrorDetails(code=self.code, message=str(self), path=self.path)


class Settings(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, extra="forbid", strict=True)

    @field_validator("*", mode="before")
    @classmethod
    def reject_nulls(cls, value: object) -> object:
        """Reject nulls in explicitly supplied settings."""
        if value is None:
            raise ValueError("Omit optional settings instead of setting them to null")
        return value


class Diagnostics(Settings):
    default_ping_count: Timer = 3
    max_ping_count: Timer = 10
    max_probes_per_request: Timer = 100
    max_destinations_per_request: Timer = 16
    device_concurrency: Timer = 2
    max_concurrent_diagnostics: Timer = 32
    ping_reply_timeout_ms: Annotated[Timer, Field(multiple_of=1000)] = 1000
    command_timeout_ms: Timer = 30_000
    http_timeout_ms: Timer = 35_000
    overall_operation_timeout_ms: Timer = 60_000
    native_request_timeout: bool = True
    default_capture_packet_count: Timer = 10
    max_capture_packet_count: Annotated[Timer, Field(le=10_000)] = 1000
    default_capture_window_seconds: Timer = 10
    max_capture_window_seconds: Timer = 60
    max_capture_packets_per_request: Timer = 2000
    capture_device_concurrency: Timer = 1
    capture_overall_operation_timeout_ms: Timer = 90_000

    @model_validator(mode="after")
    def check_limits(self) -> Diagnostics:
        """Check that related diagnostic limits are consistent."""
        limits = [
            (self.default_ping_count, self.max_ping_count, "defaultPingCount", "maxPingCount"),
            (
                self.max_ping_count,
                self.max_probes_per_request,
                "maxPingCount",
                "maxProbesPerRequest",
            ),
            (
                self.device_concurrency,
                self.max_concurrent_diagnostics,
                "deviceConcurrency",
                "maxConcurrentDiagnostics",
            ),
            (
                self.ping_bound_ms(self.max_ping_count),
                self.command_timeout_ms,
                "maximum ping execution bound",
                "commandTimeoutMs",
            ),
            (
                self.command_timeout_ms + 1000,
                self.http_timeout_ms,
                "commandTimeoutMs + 1000",
                "httpTimeoutMs",
            ),
            (
                self.default_capture_packet_count,
                self.max_capture_packet_count,
                "defaultCapturePacketCount",
                "maxCapturePacketCount",
            ),
            (
                self.max_capture_packet_count,
                self.max_capture_packets_per_request,
                "maxCapturePacketCount",
                "maxCapturePacketsPerRequest",
            ),
            (
                self.default_capture_window_seconds,
                self.max_capture_window_seconds,
                "defaultCaptureWindowSeconds",
                "maxCaptureWindowSeconds",
            ),
            (
                self.capture_device_concurrency,
                self.device_concurrency,
                "captureDeviceConcurrency",
                "deviceConcurrency",
            ),
            (
                self.max_capture_window_seconds * 1000 + 1,
                self.capture_overall_operation_timeout_ms,
                "capture window plus margin",
                "captureOverallOperationTimeoutMs",
            ),
            (
                self.max_capture_window_seconds * 1000 + 5000,
                2_147_483_647,
                "capture HTTP deadline",
                "maximum timer",
            ),
        ]
        for value, maximum, name, limit in limits:
            if value > maximum:
                raise ValueError(f"{name} must not exceed {limit}")
        return self

    def ping_bound_ms(self, count: int) -> int:
        """Calculate a conservative device execution budget for a ping."""
        return count * (1000 + self.ping_reply_timeout_ms) + 1000


class DefaultConnection(Settings):
    model_config = ConfigDict(extra="ignore")

    ansible_user: NonEmpty | None = None
    ansible_httpapi_port: Positive | None = None
    mcp_validate_certs: bool | None = None
    mcp_password_env: NonEmpty | None = None


class RemoteInventory(Settings):
    plugin: Literal["NetBoxInventory2", "InfrahubInventory", "NautobotInventory"]
    options: dict[str, Any] = Field(default_factory=dict, repr=False)
    token_env: NonEmpty | None = None

    @property
    def source(self) -> Literal["netbox", "infrahub", "nautobot"]:
        """Return the short name of the configured inventory source."""
        match self.plugin:
            case "NetBoxInventory2":
                return "netbox"
            case "InfrahubInventory":
                return "infrahub"
            case "NautobotInventory":
                return "nautobot"


class Config(Settings):
    version: Literal[1] = 1
    inventory: NonEmpty | RemoteInventory | None = None
    actor: NonEmpty | None = None
    log_file: NonEmpty | None = None
    ca_file: NonEmpty | None = None
    read_timeout_ms: Positive = 10_000
    overall_operation_timeout_ms: Positive | None = None
    device_concurrency: Positive = 3
    read_fan_out: Positive = 10
    max_read_targets: Positive = 50
    max_show_commands_per_request: Positive = 5
    max_logging_messages_per_request: Annotated[Positive, Field(le=9999)] = 1000
    max_response_size_bytes: Positive = 1_048_576
    eapi_version: Literal["latest", 1] = "latest"
    secret_env_prefixes: list[NonEmpty] = Field(default_factory=lambda: ["EOS_MCP_"])
    privileged_show_commands: list[PrivilegedShow] = ["show event-monitor"]
    default_connection: DefaultConnection = Field(default_factory=DefaultConnection)
    diagnostics: Diagnostics = Field(default_factory=Diagnostics)

    @model_validator(mode="after")
    def check_diagnostic_concurrency(self) -> Config:
        """Keep the diagnostic share within the device connection limit."""
        if len(set(self.privileged_show_commands)) != len(self.privileged_show_commands):
            raise ValueError("Duplicate privileged show commands are not allowed")
        if self.diagnostics.device_concurrency > self.device_concurrency:
            raise ValueError("diagnostics.deviceConcurrency must not exceed deviceConcurrency")
        return self


def load_yaml(path: Path, label: str) -> object:
    """Read a YAML file without exposing raw input in validation errors."""
    try:
        # The safe loader rejects duplicate mapping keys and does not construct Python objects.
        yaml = YAML(typ="safe", pure=True)
        return yaml.load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as error:
        raise AppError(f"{label}_read_failed", f"Could not read {label} {path}: {error}") from error
    except YAMLError as error:
        # YAML exception text can include source lines with credentials.
        mark = getattr(error, "problem_mark", None)
        location = f" at line {mark.line + 1}" if mark else ""
        raise AppError(f"{label}_invalid_yaml", f"Invalid {label} YAML{location}") from error


def load_config(
    path: Path | None, inventory: Path | None = None, actor: str | None = None
) -> Config:
    """Load server settings and resolve CLI overrides and relative paths."""
    raw = load_yaml(path, "config") if path else {}
    try:
        config = Config.model_validate(raw)
    except ValidationError as error:
        issues = error.errors(include_input=False, include_context=False, include_url=False)
        details = ", ".join(
            f"{'.'.join(map(str, issue['loc']))}: {issue['msg']}" for issue in issues
        )
        raise AppError("config_schema_invalid", f"Invalid server config: {details}") from error
    root = path.resolve().parent if path else Path.cwd()
    for field in ("log_file", "ca_file"):
        value = getattr(config, field)
        if value is not None:
            setattr(config, field, str((root / value).resolve()))
    if inventory is not None:
        config.inventory = str(inventory.resolve())
    elif isinstance(config.inventory, str):
        config.inventory = str((root / config.inventory).resolve())
    elif config.inventory is not None and config.inventory.source != "nautobot":
        options = config.inventory.options
        group_file = "groups.yaml" if config.inventory.source == "netbox" else "group.yaml"
        for field, default in (("defaults_file", "defaults.yaml"), ("group_file", group_file)):
            value = options.get(field, default)
            if not isinstance(value, str) or not value:
                raise AppError("config_schema_invalid", f"inventory.options.{field} must be a path")
            options[field] = str((root / Path(value).expanduser()).resolve())
        if config.inventory.source == "netbox" and isinstance(options.get("ssl_verify"), str):
            options["ssl_verify"] = str((root / Path(options["ssl_verify"]).expanduser()).resolve())
    if actor is not None:
        if not actor:
            raise AppError("config_resolved_invalid", "actor must not be empty")
        config.actor = actor
    return config
