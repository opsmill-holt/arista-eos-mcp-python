"""Read-only EOS commands and normalization of their results."""

import re
from typing import Literal

from nornir.core.task import Task
from nornir_eos_eapi import OutputMode

from .config import AppError
from .inventory import Device
from .runtime import Payload, Runtime, success

Severity = Literal[
    "emergencies",
    "alerts",
    "critical",
    "errors",
    "warnings",
    "notifications",
    "informational",
    "debugging",
]
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
SQL_PREFIX = re.compile(
    r"^show\s+event-monitor\s+([a-z]+)(?![\w-])\s*(.*)$", re.I | re.S | re.ASCII
)


def single_line(value: str, label: str) -> str:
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
        self.runtime = runtime

    async def version(self, target: str, include_raw: bool, *, facts: bool) -> Payload:
        async def run(task: Task, host: Device) -> list[Payload]:
            commands = await self.runtime.read(task, ["show version"], include_raw=include_raw)
            result = success(host)
            if facts:
                output = commands[0]["output"]
                if not isinstance(output, dict):
                    raise AppError("facts_payload_invalid", "Unexpected show version payload")
                fields = {
                    "hostname": "device_hostname",
                    "modelName": "model",
                    "serialNumber": "serial_number",
                    "version": "eos_version",
                    "systemMacAddress": "system_mac",
                }
                data = {"inventory_hostname": host.name}
                data.update(
                    {
                        dest: output[key]
                        for key, dest in fields.items()
                        if isinstance(output.get(key), str)
                    }
                )
                if type(output.get("uptime")) in {int, float}:
                    data["uptime"] = output["uptime"]
                result["facts"] = data
            if include_raw:
                result["command_results"] = commands
            return [result]

        return await self.runtime.dispatch(
            target,
            self.runtime.target(target),
            run,
            fallback="facts_collection_failed" if facts else "probe_failed",
            operation="eos_get_facts" if facts else "eos_probe_devices",
            deadline_ms=self.runtime.config.overall_operation_timeout_ms,
        )

    async def show(
        self,
        target: str,
        command: str | None,
        commands: list[str] | None,
        output_format: OutputMode,
        include_raw: bool,
    ) -> Payload:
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

        async def run(task: Task, host: Device) -> list[Payload]:
            results = await self.runtime.read(
                task, normalized, mode, enable=enable, include_raw=include_raw
            )
            command_results = (
                [{**entry, "privileged": True} for entry in results] if enable else results
            )
            return [
                success(
                    host,
                    actual_output_format=results[0]["output_format"],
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
            extra={"requested_output_format": output_format},
        )

    async def running_config(self, target: str, section: str | None) -> Payload:
        section = single_line(section, "running config section") if section is not None else None
        resolved = self.runtime.target(target)
        if resolved[0] == "group" and section is None:
            raise AppError(
                "running_config_section_required",
                "Group targets for eos_get_running_config require a section",
            )
        command = f"show running-config section {section}" if section else "show running-config"

        async def run(task: Task, host: Device) -> list[Payload]:
            (result,) = await self.runtime.read(task, [command], "text", enable=True)
            return [success(host, config_text=result["output"])]

        return await self.runtime.dispatch(
            target,
            resolved,
            run,
            fallback="running_config_failed",
            operation="eos_get_running_config",
            deadline_ms=self.runtime.config.overall_operation_timeout_ms,
            extra={"section_requested": section},
        )

    async def logging(self, target: str, severity: Severity, count: int) -> Payload:
        if not 1 <= count <= self.runtime.config.max_logging_messages_per_request:
            raise AppError(
                "logging_message_count_limit_exceeded",
                "Message count exceeds maxLoggingMessagesPerRequest",
            )
        command = f"show logging threshold {severity} {count}"

        async def run(task: Task, host: Device) -> list[Payload]:
            (result,) = await self.runtime.read(task, [command], "text")
            return [success(host, command=command, log_text=result["output"])]

        return await self.runtime.dispatch(
            target,
            self.runtime.target(target),
            run,
            fallback="logging_failed",
            operation="eos_show_logging",
            deadline_ms=self.runtime.config.overall_operation_timeout_ms,
            extra={"minimum_severity": severity, "message_count": count},
        )
