"""Typed results shared by the EOS runtime, CLI, and MCP tools."""

from typing import Annotated, Literal

from nornir_eos_eapi import CommandResult, OutputFormat, OutputMode
from pydantic import BaseModel, ConfigDict, Field

from .config import Diagnostics, ErrorDetails, PrivilegedShow

type Operation = Literal["read", "ping", "packet_capture"]
type DiagnosticKind = Literal["ping", "packet_capture"]
type TargetType = Literal["host", "group"]
type InventorySchema = Literal[
    "canonical-ansible-yaml", "simplified-yaml", "netbox", "infrahub", "nautobot"
]
type Severity = Literal[
    "emergencies",
    "alerts",
    "critical",
    "errors",
    "warnings",
    "notifications",
    "informational",
    "debugging",
]


def is_none(value: object) -> bool:
    """Identify unset fields that are omitted from the wire response."""
    return value is None


class HostView(BaseModel):
    inventory_hostname: str
    resolved_endpoint: str
    eligible: bool
    read_allowed: bool
    diagnostics_allowed: bool
    packet_capture_allowed: bool
    ineligibility_reasons: list[str]
    group_memberships: list[str]


class GroupView(BaseModel):
    name: str
    actionable: bool
    eligible_host_count: int
    ineligible_host_count: int
    resolved_hosts: list[str]
    children: list[str]


class InventoryView(BaseModel):
    hosts: list[HostView]
    groups: list[GroupView]


class InventorySummary(BaseModel):
    model_config = ConfigDict(serialize_by_alias=True)

    path: str | None
    basename: str | None
    schema_kind: InventorySchema = Field(serialization_alias="schemaKind")
    total_hosts: int = Field(serialization_alias="totalHostCount")
    total_groups: int = Field(serialization_alias="totalGroupCount")
    eos_eligible_hosts: int = Field(serialization_alias="eosEligibleHostCount")
    read_allowed_hosts: int = Field(serialization_alias="readAllowedHostCount")


class InventoryValidation(BaseModel):
    model_config = ConfigDict(serialize_by_alias=True)

    ok: bool
    schema_kind: InventorySchema | None = Field(serialization_alias="schemaKind")
    summary: InventorySummary | None
    hosts: list[HostView]
    errors: list[ErrorDetails]
    notes: list[str]


class DeniedDevice(BaseModel):
    inventory_hostname: str
    reason: Literal["ineligible", "inventory_policy_denied"]


class TargetPreview(BaseModel):
    target: str
    operation: Operation
    allowed: bool
    resolved_devices: list[str]
    target_count: int
    max_read_targets: int
    live_readiness_evaluated: Literal[False] = False
    dynamic_capacity_evaluated: Literal[False] = False
    target_type: TargetType | None = Field(default=None, exclude_if=is_none)
    denied_devices: list[DeniedDevice] | None = Field(default=None, exclude_if=is_none)
    error: ErrorDetails | None = Field(default=None, exclude_if=is_none)


class Facts(BaseModel):
    inventory_hostname: str
    device_hostname: str | None = Field(default=None, exclude_if=is_none)
    model: str | None = Field(default=None, exclude_if=is_none)
    serial_number: str | None = Field(default=None, exclude_if=is_none)
    eos_version: str | None = Field(default=None, exclude_if=is_none)
    uptime: int | float | None = Field(default=None, exclude_if=is_none)
    system_mac: str | None = Field(default=None, exclude_if=is_none)


class PingRequest(BaseModel):
    kind: Literal["ping"] = "ping"
    destinations: list[str]
    count: int
    vrf: str | None = Field(default=None, exclude_if=is_none)
    source: str | None = Field(default=None, exclude_if=is_none)


class CaptureRequest(BaseModel):
    kind: Literal["packet_capture"] = "packet_capture"
    interface: str
    packet_count: int
    window_seconds: int
    vrf: str | None = Field(default=None, exclude_if=is_none)
    filter: str | None = Field(default=None, exclude_if=is_none)


type DiagnosticRequest = Annotated[PingRequest | CaptureRequest, Field(discriminator="kind")]


class RoundTripTime(BaseModel):
    min: float
    avg: float
    max: float


class PingFinding(BaseModel):
    kind: Literal["ping"] = "ping"
    reachability: Literal["reachable", "unreachable", "partial"]
    packets_sent: int
    packets_received: int
    packet_loss_percent: float
    rtt_ms: RoundTripTime | None


class CaptureFinding(BaseModel):
    kind: Literal["packet_capture"] = "packet_capture"
    capture: Literal["complete", "unfilled"]
    requested_packet_count: int
    window_seconds: int
    packets: list[str]


class DeviceResultBase(BaseModel):
    inventory_hostname: str
    resolved_endpoint: str
    destination: str | None = Field(default=None, exclude_if=is_none)
    raw_output: str | None = Field(default=None, exclude_if=is_none)


class DeviceSuccess(DeviceResultBase):
    status: Literal["success"] = "success"
    facts: Facts | None = Field(default=None, exclude_if=is_none)
    command_results: list[CommandResult] | None = Field(default=None, exclude_if=is_none)
    actual_output_format: OutputFormat | None = Field(default=None, exclude_if=is_none)
    config_text: str | None = Field(default=None, exclude_if=is_none)
    command: str | None = Field(default=None, exclude_if=is_none)
    log_text: str | None = Field(default=None, exclude_if=is_none)
    finding: Annotated[PingFinding | CaptureFinding, Field(discriminator="kind")] | None = Field(
        default=None, exclude_if=is_none
    )


class DeviceFailure(DeviceResultBase):
    status: Literal["failed"] = "failed"
    error_code: str
    message: str


type DeviceResult = Annotated[DeviceSuccess | DeviceFailure, Field(discriminator="status")]


class ResultSummary(BaseModel):
    total_count: int
    success_count: int
    failed_count: int


class TargetResult(BaseModel):
    target: str
    target_type: TargetType
    resolved_devices: list[str]
    summary: ResultSummary
    results: list[DeviceResult]


class ShowResult(TargetResult):
    requested_output_format: OutputMode


class RunningConfigResult(TargetResult):
    section_requested: str | None


class LoggingResult(TargetResult):
    minimum_severity: Severity
    message_count: int


class DiagnosticResult(TargetResult):
    request: DiagnosticRequest


class ReservationView(BaseModel):
    reservation_id: str
    inventory_hostname: str
    diagnostic: DiagnosticKind
    reserved_at: str
    state: Literal["active", "uncertain"]
    uncertain_since: str | None = Field(default=None, exclude_if=is_none)
    releases_at: str | None = Field(default=None, exclude_if=is_none)
    reason_code: str | None = Field(default=None, exclude_if=is_none)


class SlotCounts(BaseModel):
    active_count: int = 0
    queued_count: int = 0
    uncertain_count: int = 0


class DeviceCapacity(SlotCounts):
    inventory_hostname: str
    available_count: int = 0
    read_active_count: int = 0
    read_queued_count: int = 0
    kinds: dict[DiagnosticKind, SlotCounts] = Field(default_factory=dict)


class CapacitySnapshot(SlotCounts):
    limit: int
    device_limit: int
    eapi_device_limit: int
    available_count: int
    devices: list[DeviceCapacity]
    reservations: list[ReservationView]


class ServerInventory(BaseModel):
    basename: str | None = None
    schema_kind: InventorySchema | None = None
    total_hosts: int | None = None
    total_groups: int | None = None
    eos_eligible_hosts: int | None = None
    read_allowed_hosts: int | None = None


class ServerCapabilities(BaseModel):
    tool_prefix: Literal["eos_"] = "eos_"
    supported_inventory_schemas: tuple[InventorySchema, ...] = (
        "canonical-ansible-yaml",
        "simplified-yaml",
        "netbox",
        "infrahub",
        "nautobot",
    )
    output_modes: tuple[OutputMode, ...] = ("auto", "json", "text")
    eapi_version: Literal["latest", 1]
    privileged_show_commands: list[PrivilegedShow]


class ServerLimits(BaseModel):
    read_timeout_ms: int
    overall_operation_timeout_ms: int | None
    device_concurrency: int
    read_fan_out: int
    max_read_targets: int
    max_show_commands_per_request: int
    max_logging_messages_per_request: int
    max_response_size_bytes: int
    diagnostics: Diagnostics


class ServerDiagnostics(BaseModel):
    capacity: CapacitySnapshot | None


class LoggingInfo(BaseModel):
    actor: str | None
    log_file_configured: bool


class TLSInfo(BaseModel):
    custom_ca_configured: bool


class ServerInfo(BaseModel):
    server_name: str
    server_version: str
    instance_id: str
    started_at: str
    runtime_mode: Literal["read-only"] = "read-only"
    inventory: ServerInventory
    capabilities: ServerCapabilities
    limits: ServerLimits
    diagnostics: ServerDiagnostics
    logging: LoggingInfo
    tls: TLSInfo
