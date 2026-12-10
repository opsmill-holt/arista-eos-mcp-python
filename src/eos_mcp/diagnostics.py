"""Bounded ping and packet capture over EOS eAPI."""

import asyncio
import ipaddress
import re
from functools import partial

from nornir.core.task import Task
from nornir_eos_eapi import EapiError
from pydantic import BaseModel, ConfigDict

from .config import AppError
from .inventory import Device
from .models import (
    CaptureFinding,
    CaptureRequest,
    DeviceResult,
    DeviceSuccess,
    DiagnosticRequest,
    DiagnosticResult,
    PingFinding,
    PingRequest,
    RoundTripTime,
)
from .reads import CONTROL
from .runtime import Runtime, failure

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address
VRF = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}")
INTERFACE = re.compile(
    r"(?:Ethernet[0-9]+(?:/[0-9]+){0,2}(?:\.[0-9]+)?|"
    r"Management[0-9]+(?:/[0-9]+)?|Loopback[0-9]+|Port-Channel[0-9]+(?:\.[0-9]+)?|"
    r"(?:Vlan|Tunnel|Vxlan)[0-9]+|any)"
)
PING_STATS = re.compile(
    r"^([0-9]+) packets transmitted, ([0-9]+)(?: packets)? received,"
    r"(?: \+[0-9]+ (?:errors|duplicates),)* ([0-9]+(?:\.[0-9]+)?)% packet loss[^\n]*$",
    re.M,
)
PING_TIMING = re.compile(
    r"^(?:rtt|round-trip) min/avg/max/(?:mdev|stddev) = "
    r"([0-9.]+)/([0-9.]+)/([0-9.]+)/[0-9.]+ ms",
    re.M,
)
EVIDENCE_ERRORS = {
    "eapi_json_rpc_error",
    "json_output_unavailable",
    "eapi_http_error",
    "eapi_response_invalid_json",
}


class Diagnostic(BaseModel):
    model_config = ConfigDict(frozen=True)
    command: str
    http_ms: int
    hold_ms: int
    native_seconds: float | None
    destination: str | None = None


def address(value: str) -> Address:
    """Validate and parse an unscoped unicast IP literal."""
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError as error:
        raise AppError(
            "diagnostic_address_invalid", "Use an unscoped IPv4 or IPv6 literal"
        ) from error
    ipv4 = parsed if isinstance(parsed, ipaddress.IPv4Address) else parsed.ipv4_mapped
    if (
        "%" in value
        or (ipv4 is not None and (ipv4.packed[0] == 0 or ipv4.packed[0] >= 224))
        or (ipv4 is None and (parsed.is_unspecified or parsed.is_multicast or parsed.is_link_local))
    ):
        raise AppError("diagnostic_address_invalid", "Use a supported unicast IPv4 or IPv6 literal")
    return parsed


def check_vrf(vrf: str | None) -> None:
    """Validate a VRF name when one is supplied."""
    if vrf is not None and not VRF.fullmatch(vrf):
        raise AppError(
            "diagnostic_vrf_invalid", "VRF must be a single safe identifier of 1–64 characters"
        )


def bounded(value: int | None, default: int, maximum: int, code: str, label: str) -> int:
    """Select a default or validate a requested diagnostic limit."""
    result = default if value is None else value
    if not 1 <= result <= maximum:
        raise AppError(code, f"{label} must be between 1 and {maximum}")
    return result


def ping_finding(output: str, count: int) -> PingFinding:
    """Parse packet counts, loss, and timing from EOS ping output."""
    text = output.replace("\r\n", "\n")
    if re.search(r"^(?:ping6?:|%)", text, re.M):
        raise AppError("diagnostic_command_failed", "EOS could not execute the requested ping")
    mismatch = AppError(
        "diagnostic_output_unrecognized", "EOS ping packet summary was incomplete or inconsistent"
    )
    lines = PING_STATS.findall(text)
    if len(lines) != 1:
        raise mismatch
    sent, received = map(int, lines[0][:2])
    if sent != count or not 0 <= received <= sent:
        raise mismatch
    loss = 100 * (sent - received) / sent
    reported = float(lines[0][2])
    if not 0 <= reported <= 100 or abs(reported - loss) > 1:
        raise mismatch
    rtt = None
    timing = PING_TIMING.search(text)
    if timing:
        try:
            low, average, high = map(float, timing.groups())
        except ValueError as error:
            raise mismatch from error
        if not received or not 0 <= low <= average <= high < float("inf"):
            raise mismatch
        rtt = RoundTripTime(min=low, avg=average, max=high)
    elif re.search(r"^(?:rtt|round-trip) ", text, re.M):
        raise mismatch
    reachability = "unreachable" if not received else "reachable" if received == sent else "partial"
    return PingFinding(
        reachability=reachability,
        packets_sent=sent,
        packets_received=received,
        packet_loss_percent=round(loss, 4),
        rtt_ms=rtt,
    )


class Diagnostics:
    def __init__(self, runtime: Runtime):
        """Bind diagnostics to the shared runtime and its limits."""
        self.runtime = runtime
        self.config = runtime.config.diagnostics

    async def ping(
        self,
        target: str,
        destinations: list[str],
        count: int | None,
        vrf: str | None,
        source: str | None,
        include_raw: bool,
    ) -> DiagnosticResult:
        """Validate a ping request and prepare one command per destination."""
        cfg = self.config
        if not 1 <= len(destinations) <= cfg.max_destinations_per_request:
            raise AppError(
                "diagnostic_destination_limit_exceeded",
                f"Provide between 1 and {cfg.max_destinations_per_request} destinations",
            )
        parsed = [address(item) for item in destinations]
        if len(set(parsed)) != len(parsed):
            raise AppError(
                "diagnostic_destination_duplicate",
                "Each destination may appear only once per request",
            )
        count = bounded(
            count,
            cfg.default_ping_count,
            cfg.max_ping_count,
            "diagnostic_count_invalid",
            "Ping count",
        )
        check_vrf(vrf)
        if source is not None:
            family = address(source).version
            if any(item.version != family for item in parsed):
                raise AppError(
                    "diagnostic_source_invalid",
                    "Source and destination must use the same address family",
                )
        request = PingRequest(destinations=destinations, count=count, vrf=vrf, source=source)
        commands = []
        for destination, ip in zip(destinations, parsed, strict=True):
            words = [
                "ping",
                *(["vrf", vrf] if vrf else []),
                "ip" if ip.version == 4 else "ipv6",
                destination,
                *(["source", source] if source else []),
                "repeat",
                str(count),
                "timeout",
                str(cfg.ping_reply_timeout_ms // 1000),
                "interval",
                "1",
                "size",
                "64",
            ]
            commands.append(
                Diagnostic(
                    command=" ".join(words),
                    http_ms=cfg.http_timeout_ms,
                    hold_ms=cfg.command_timeout_ms,
                    native_seconds=cfg.command_timeout_ms / 1000
                    if cfg.native_request_timeout
                    else None,
                    destination=destination,
                )
            )
        return await self.execute(
            target, request, commands, include_raw, cfg.overall_operation_timeout_ms
        )

    async def capture(
        self,
        target: str,
        interface: str,
        vrf: str | None,
        capture_filter: str | None,
        packet_count: int | None,
        window_seconds: int | None,
    ) -> DiagnosticResult:
        """Validate a capture request and prepare its bounded command."""
        cfg = self.config
        if not INTERFACE.fullmatch(interface):
            raise AppError(
                "packet_capture_interface_invalid", "Use a full EOS interface name or any"
            )
        if vrf is not None and interface != "any":
            raise AppError(
                "packet_capture_vrf_requires_any", "VRF is only accepted with interface any"
            )
        check_vrf(vrf)
        if capture_filter is not None and (
            not capture_filter.strip()
            or len(capture_filter.encode("utf-16-le")) // 2 > 4096
            or CONTROL.search(capture_filter)
        ):
            raise AppError(
                "packet_capture_filter_invalid",
                "Use a non-blank pcap filter up to 4096 characters without control characters",
            )
        count = bounded(
            packet_count,
            cfg.default_capture_packet_count,
            cfg.max_capture_packet_count,
            "packet_capture_count_invalid",
            "Packet count",
        )
        window = bounded(
            window_seconds,
            cfg.default_capture_window_seconds,
            cfg.max_capture_window_seconds,
            "packet_capture_window_invalid",
            "Window",
        )
        request = CaptureRequest(
            interface=interface,
            packet_count=count,
            window_seconds=window,
            vrf=vrf,
            filter=capture_filter,
        )
        words = ["tcpdump", "interface", interface]
        if vrf is not None:
            words.extend(["vrf", vrf])
        words.extend(["packet-count", str(count)])
        if capture_filter is not None:
            words.extend(["filter", capture_filter])
        command = Diagnostic(
            command=" ".join(words),
            http_ms=window * 1000 + 5000,
            hold_ms=window * 1000 + 2000,
            native_seconds=window,
        )
        return await self.execute(
            target, request, [command], False, cfg.capture_overall_operation_timeout_ms
        )

    async def execute(
        self,
        target: str,
        request: DiagnosticRequest,
        commands: list[Diagnostic],
        raw: bool,
        deadline_ms: int,
    ) -> DiagnosticResult:
        """Enforce request budgets and dispatch the prepared diagnostics."""
        kind = request.kind
        resolved = self.runtime.target(target, kind)
        if isinstance(request, PingRequest):
            cost, budget = request.count * len(commands), self.config.max_probes_per_request
            code, setting = "diagnostic_probe_limit_exceeded", "maxProbesPerRequest"
        else:
            cost, budget = request.packet_count, self.config.max_capture_packets_per_request
            code, setting = "packet_capture_packet_limit_exceeded", "maxCapturePacketsPerRequest"
        if len(resolved[1]) * cost > budget:
            raise AppError(code, f"Request exceeds {setting} {budget}")
        deadline = asyncio.get_running_loop().time() + deadline_ms / 1000

        async def run(task: Task, device: Device) -> list[DeviceResult]:
            """Run the prepared commands concurrently for one device."""
            executions = []
            async with asyncio.TaskGroup() as group:
                for diagnostic in commands:
                    executions.append(
                        group.create_task(
                            self.measure(
                                task, device, diagnostic, request, raw=raw, deadline=deadline
                            )
                        )
                    )
            return [execution.result() for execution in executions]

        return await self.runtime.dispatch(
            target,
            resolved,
            run,
            fallback="diagnostic_execution_failed",
            operation=f"eos_{kind}",
            deadline_ms=deadline_ms,
            response=partial(DiagnosticResult, request=request),
            diagnostic=True,
        )

    async def measure(
        self,
        task: Task,
        device: Device,
        diagnostic: Diagnostic,
        request: DiagnosticRequest,
        *,
        raw: bool,
        deadline: float,
    ) -> DeviceResult:
        """Reserve capacity, execute one diagnostic, and interpret its outcome."""
        capacity = self.runtime.capacity
        slot = await capacity.acquire(device.name, request.kind)
        try:
            connection = await self.runtime.connection(task)
        except (AppError, EapiError) as error:
            capacity.release(slot)
            return failure(
                device, error, "diagnostic_execution_failed", destination=diagnostic.destination
            )
        except BaseException:
            capacity.release(slot)
            raise

        async def request_output() -> str | EapiError | None:
            """Run the eAPI request and update its reservation on completion."""
            try:
                (result,) = await connection.run(
                    [diagnostic.command],
                    "text",
                    enable=True,
                    timeout_ms=diagnostic.http_ms,
                    request_timeout=diagnostic.native_seconds,
                    request_id=slot.identifier,
                )
            except EapiError as error:
                if error.device_time_limit:
                    capacity.release(slot)
                    return None
                capacity.mark_uncertain(slot, error.code, diagnostic.hold_ms)
                return error
            except asyncio.CancelledError:
                capacity.release(slot)
                raise
            except Exception:
                error = EapiError("diagnostic_execution_failed", "EOS diagnostic request failed")
                capacity.mark_uncertain(slot, error.code, diagnostic.hold_ms)
                return error
            capacity.release(slot)
            return result.output

        operation = asyncio.create_task(request_output(), name=f"eapi:{request.kind}:{device.name}")
        self.runtime.diagnostic_tasks.add(operation)
        operation.add_done_callback(self.runtime.diagnostic_tasks.discard)
        try:
            observed = await asyncio.shield(operation)
        except asyncio.CancelledError:
            reason = (
                "operation_timeout"
                if asyncio.get_running_loop().time() >= deadline
                else "operation_aborted"
            )
            capacity.mark_uncertain(slot, reason, diagnostic.hold_ms)
            raise
        return interpret(device, diagnostic, request, observed, raw)


def interpret(
    device: Device,
    diagnostic: Diagnostic,
    request: DiagnosticRequest,
    observed: str | EapiError | None,
    raw: bool,
) -> DeviceResult:
    """Convert the device output or error into a diagnostic result."""
    raw_output = observed if raw and isinstance(observed, str) else None
    if isinstance(observed, EapiError):
        error = observed
        if observed.code in EVIDENCE_ERRORS:
            if raw:
                entries = observed.data if isinstance(observed.data, list) else []
                evidence = "".join(
                    entry["output"]
                    for entry in entries
                    if isinstance(entry, dict) and isinstance(entry.get("output"), str)
                )
                raw_output = evidence or str(observed)
            error = EapiError(observed.code, f"EOS diagnostic request failed ({observed.code})")
        return failure(
            device,
            error,
            "diagnostic_execution_failed",
            destination=diagnostic.destination,
            raw_output=raw_output,
        )
    try:
        if isinstance(request, PingRequest):
            if observed is None:
                raise AppError(
                    "ping_device_time_limit_reached", "EOS stopped the ping before it finished"
                )
            finding = ping_finding(observed, request.count)
        else:
            packets = (
                [line for line in observed.splitlines() if line.strip()]
                if observed is not None
                else []
            )
            if observed is not None and not packets:
                raise AppError(
                    "packet_capture_filter_rejected", "tcpdump exited without capturing any packets"
                )
            finding = CaptureFinding(
                capture="unfilled" if observed is None else "complete",
                requested_packet_count=request.packet_count,
                window_seconds=request.window_seconds,
                packets=packets,
            )
    except AppError as error:
        return failure(
            device,
            error,
            "diagnostic_execution_failed",
            destination=diagnostic.destination,
            raw_output=raw_output,
        )
    return DeviceSuccess(
        inventory_hostname=device.name,
        resolved_endpoint=device.endpoint,
        finding=finding,
        destination=diagnostic.destination,
        raw_output=raw_output,
    )
