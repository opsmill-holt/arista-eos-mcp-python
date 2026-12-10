"""Read-only EOS commands and normalization of their results."""

import re
from functools import partial

from nornir.core.task import Task
from nornir_eos_eapi import OutputMode

from .config import AppError
from .inventory import Device
from .models import (
    DeviceResult,
    DeviceSuccess,
    Facts,
    LoggingResult,
    RunningConfigResult,
    Severity,
    ShowResult,
    TargetResult,
)
from .runtime import Runtime

CONTROL = re.compile(r"[\x00-\x1f\x7f]")
SQL_PREFIX = re.compile(
    r"^show\s+event-monitor\s+([a-z]+)(?![\w-])\s*(.*)$", re.I | re.S | re.ASCII
)


def single_line(value: str, label: str) -> str:
    """Validate a single-line EOS command or section selector."""
    value = value.strip()
    if not value:
        raise AppError("eos_input_empty", f"{label} must not be empty")
    if CONTROL.search(value) or re.search(r"[|><;&`$]", value):
        raise AppError(
            "eos_input_invalid",
            f"{label} must be a single line without CLI modifiers or shell metacharacters",
        )
    return value


def show_command(command: str) -> str:
    """Normalize a read-only show command and check Event Monitor SQL."""
    match = SQL_PREFIX.fullmatch(command.strip())
    if match and "sqlite".startswith(match[1].lower()):
        statement = match[2].strip().removesuffix(";").rstrip()
        if (
            CONTROL.search(command.strip())
            or not re.match(r"^(?:select|with)(?![\w$])", statement, re.I | re.ASCII)
            or re.search(r"[;`$&]|(?<!\|)\|(?!\|)|\|{3,}|>\s*[A-Za-z][\w-]*:", statement)
        ):
            raise AppError(
                "event_monitor_sqlite_rejected",
                "Event Monitor SQL accepts one read-only SELECT or WITH statement",
            )
        return f"show event-monitor sqlite {statement}"
    normalized = single_line(command, "show command")
    lowered = normalized.lower()
    if lowered != "show" and not lowered.startswith("show "):
        raise AppError("show_command_invalid", "Only show commands are allowed in eos_run_show")
    return normalized


class Reads:
    def __init__(self, runtime: Runtime):
        """Bind read operations to the shared runtime."""
        self.runtime = runtime

    async def version(self, target: str, include_raw: bool, *, facts: bool) -> TargetResult:
        """Probe eAPI connectivity or return facts from show version."""

        async def run(task: Task, host: Device) -> list[DeviceResult]:
            """Read the version and project any requested facts and raw output."""
            commands = await self.runtime.read(task, ["show version"], include_raw=include_raw)
            details = None
            if facts:
                output = commands[0].output
                if not isinstance(output, dict):
                    raise AppError("facts_payload_invalid", "Unexpected show version payload")
                fields = {
                    "hostname": "device_hostname",
                    "modelName": "model",
                    "serialNumber": "serial_number",
                    "version": "eos_version",
                    "systemMacAddress": "system_mac",
                }
                data = {
                    field: output[key]
                    for key, field in fields.items()
                    if isinstance(output.get(key), str)
                }
                uptime = output.get("uptime")
                details = Facts(
                    inventory_hostname=host.name,
                    uptime=uptime if type(uptime) in {int, float} else None,
                    **data,
                )
            return [
                DeviceSuccess(
                    inventory_hostname=host.name,
                    resolved_endpoint=host.endpoint,
                    facts=details,
                    command_results=commands if include_raw else None,
                )
            ]

        return await self.runtime.dispatch(
            target,
            self.runtime.target(target),
            run,
            fallback="facts_collection_failed" if facts else "probe_failed",
            operation="eos_get_facts" if facts else "eos_probe_devices",
            response=TargetResult,
            deadline_ms=self.runtime.config.overall_operation_timeout_ms,
        )

    async def show(
        self,
        target: str,
        command: str | None,
        commands: list[str] | None,
        output_format: OutputMode,
        include_raw: bool,
    ) -> ShowResult:
        """Validate and execute a batch of EOS show commands."""
        if (command is None) == (commands is None):
            raise AppError(
                "show_commands_input_invalid", "Exactly one of command or commands must be provided"
            )
        normalized = [
            show_command(cmd) for cmd in ([command] if command is not None else commands or [])
        ]
        if not normalized:
            raise AppError("show_commands_missing", "Provide at least one show command")
        if len(normalized) > self.runtime.config.max_show_commands_per_request:
            raise AppError(
                "show_command_limit_exceeded",
                "Show command count exceeds maxShowCommandsPerRequest",
            )
        allowed = self.runtime.config.privileged_show_commands
        privileged_count = 0
        for cmd in normalized:
            lowered = " ".join(cmd.lower().split())
            privileged_count += any(
                lowered == prefix or lowered.startswith(prefix + " ") for prefix in allowed
            )
        if 0 < privileged_count < len(normalized):
            raise AppError(
                "show_command_privilege_mixed", "Send privileged show commands in their own request"
            )
        enable = privileged_count > 0
        mode = "text" if enable and output_format == "auto" else output_format

        async def run(task: Task, host: Device) -> list[DeviceResult]:
            """Execute the batch on one host and attach its output format."""
            results = await self.runtime.read(
                task, normalized, mode, enable=enable, include_raw=include_raw
            )
            command_results = (
                [entry.model_copy(update={"privileged": True}) for entry in results]
                if enable
                else results
            )
            return [
                DeviceSuccess(
                    inventory_hostname=host.name,
                    resolved_endpoint=host.endpoint,
                    actual_output_format=results[0].output_format,
                    command_results=command_results,
                )
            ]

        return await self.runtime.dispatch(
            target,
            self.runtime.target(target),
            run,
            fallback="show_command_failed",
            operation="eos_run_show",
            deadline_ms=self.runtime.config.overall_operation_timeout_ms,
            response=partial(ShowResult, requested_output_format=output_format),
        )

    async def running_config(self, target: str, section: str | None) -> RunningConfigResult:
        """Read the running configuration or a selected section."""
        section = single_line(section, "running config section") if section is not None else None
        resolved = self.runtime.target(target)
        if resolved[0] == "group" and section is None:
            raise AppError(
                "running_config_section_required",
                "Group targets for eos_get_running_config require a section",
            )
        command = f"show running-config section {section}" if section else "show running-config"

        async def run(task: Task, host: Device) -> list[DeviceResult]:
            """Read the requested running-config section from one host."""
            (result,) = await self.runtime.read(task, [command], "text", enable=True)
            return [
                DeviceSuccess(
                    inventory_hostname=host.name,
                    resolved_endpoint=host.endpoint,
                    config_text=result.output,
                )
            ]

        return await self.runtime.dispatch(
            target,
            resolved,
            run,
            fallback="running_config_failed",
            operation="eos_get_running_config",
            deadline_ms=self.runtime.config.overall_operation_timeout_ms,
            response=partial(RunningConfigResult, section_requested=section),
        )

    async def logging(self, target: str, severity: Severity, count: int) -> LoggingResult:
        """Read logs at the requested severity threshold and message limit."""
        if not 1 <= count <= self.runtime.config.max_logging_messages_per_request:
            raise AppError(
                "logging_message_count_limit_exceeded",
                "Message count exceeds maxLoggingMessagesPerRequest",
            )
        command = f"show logging threshold {severity} {count}"

        async def run(task: Task, host: Device) -> list[DeviceResult]:
            """Fetch the prepared logging query from one host."""
            (result,) = await self.runtime.read(task, [command], "text")
            return [
                DeviceSuccess(
                    inventory_hostname=host.name,
                    resolved_endpoint=host.endpoint,
                    command=command,
                    log_text=result.output,
                )
            ]

        return await self.runtime.dispatch(
            target,
            self.runtime.target(target),
            run,
            fallback="logging_failed",
            operation="eos_show_logging",
            deadline_ms=self.runtime.config.overall_operation_timeout_ms,
            response=partial(LoggingResult, minimum_severity=severity, message_count=count),
        )
