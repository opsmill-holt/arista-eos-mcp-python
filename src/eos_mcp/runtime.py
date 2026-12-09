"""Shared inventory, Nornir dispatch and per-device eAPI capacity."""

import asyncio
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from importlib.metadata import version
from uuid import uuid4

from nornir.core import Nornir
from nornir.core.inventory import Hosts
from nornir.core.inventory import Inventory as NornirInventory
from nornir.core.plugins.connections import CapabilityConnectionPluginRegister
from nornir.core.task import Result, Task
from nornir.plugins.runners import AsyncioRunner
from nornir_eos_eapi import CONNECTION_NAME, CommandResult, EapiConnection, EapiError, OutputMode

from .capacity import Capacity
from .config import AppError, Config
from .inventory import Device, Inventory, connection_host
from .models import (
    CapacitySnapshot,
    DeniedDevice,
    DeviceFailure,
    DeviceResult,
    LoggingInfo,
    Operation,
    ResultSummary,
    ServerCapabilities,
    ServerDiagnostics,
    ServerInfo,
    ServerInventory,
    ServerLimits,
    TargetPreview,
    TargetResult,
    TargetType,
    TLSInfo,
)

NAME = "eos-mcp-server"
VERSION = version("arista-eos-mcp")
type DeviceTask = Callable[[Task, Device], Awaitable[list[DeviceResult]]]


class Runtime:
    def __init__(self, config: Config, inventory: Inventory, *, validate: bool = True):
        """Initialize the validated host connections, runner, and capacity."""
        CapabilityConnectionPluginRegister.auto_register()
        self.config = config
        self.inventory = inventory
        self.instance_id = str(uuid4())
        self.started_at = datetime.now(UTC).isoformat()
        hosts = Hosts()
        self.connection_errors: dict[str, AppError] = {}
        for device in inventory.devices.values():
            if device.eligible:
                try:
                    hosts[device.name] = connection_host(device, config)
                except AppError as error:
                    self.connection_errors[device.name] = error
        if validate and self.connection_errors:
            raise AppError(
                "startup_connection_validation_failed",
                "Startup connection validation failed: "
                + ", ".join(str(error) for error in self.connection_errors.values()),
            )
        self.nornir = Nornir(
            inventory=NornirInventory(hosts=hosts),
            runner=AsyncioRunner(config.read_fan_out),
        )
        self.capacity = Capacity(config)
        self.diagnostic_tasks: set[asyncio.Task[str | EapiError | None]] = set()

    async def aclose(self) -> None:
        """Cancel diagnostic tasks and close shared device connections."""
        pending = list(self.diagnostic_tasks)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        self.capacity.close()
        await self.nornir.aclose_connections(on_good=True, on_failed=True)

    def target(self, name: str, operation: Operation = "read") -> tuple[TargetType, list[Device]]:
        """Resolve an inventory target and enforce its operation policy."""
        target_type, devices = self.inventory.target(name)
        self._validate_target(name, devices, operation)
        return target_type, devices

    def _validate_target(self, name: str, devices: list[Device], operation: Operation) -> None:
        """Check target size and access before eAPI dispatch."""
        if not devices:
            raise AppError("no_eligible_targets", f"Target {name} resolved to zero hosts")
        denied = [host.name for host in devices if not host.read_allowed]
        if denied:
            raise AppError("policy_denied", f"Policy denied for target {name}: {', '.join(denied)}")
        if len(devices) > self.config.max_read_targets:
            raise AppError(
                "read_target_limit_exceeded",
                f"Target exceeds maxReadTargets ({self.config.max_read_targets})",
            )
        if operation != "read":
            denied = [host.name for host in devices if not host.allowed(operation)]
            if denied:
                code = (
                    "diagnostic_policy_denied"
                    if operation == "ping"
                    else "packet_capture_policy_denied"
                )
                raise AppError(code, f"Policy denied for target {name}: {', '.join(denied)}")

    def preview(self, target: str, operation: Operation) -> TargetPreview:
        """Show target expansion and policy without contacting devices."""
        result = TargetPreview(
            target=target,
            operation=operation,
            allowed=False,
            resolved_devices=[],
            target_count=0,
            max_read_targets=self.config.max_read_targets,
        )
        try:
            target_type, devices = self.inventory.target(target)
        except AppError as error:
            result.error = error.details()
            return result
        result.target_type = target_type
        result.resolved_devices = [device.name for device in devices]
        result.target_count = len(devices)
        result.denied_devices = [
            DeniedDevice(
                inventory_hostname=device.name,
                reason="ineligible" if not device.eligible else "inventory_policy_denied",
            )
            for device in devices
            if not device.allowed(operation)
        ]
        try:
            self._validate_target(target, devices, operation)
        except AppError as error:
            result.error = error.details()
        else:
            result.allowed = True
        return result

    async def connection(self, task: Task) -> EapiConnection:
        """Get the async eAPI connection for a Nornir task host."""
        return await task.host.aget_connection(CONNECTION_NAME, self.nornir.config)

    async def read(
        self,
        task: Task,
        commands: list[str],
        mode: OutputMode = "json",
        *,
        enable: bool = False,
        include_raw: bool = False,
    ) -> list[CommandResult]:
        """Run commands while holding a shared read slot."""
        slot = await self.capacity.acquire(task.host.name, "read")
        try:
            connection = await self.connection(task)
            return await connection.run(commands, mode, enable=enable, include_raw=include_raw)
        finally:
            self.capacity.release(slot)

    async def dispatch[R: TargetResult](
        self,
        target: str,
        resolved: tuple[TargetType, list[Device]],
        work: DeviceTask,
        *,
        fallback: str,
        operation: str,
        deadline_ms: int | None,
        response: Callable[..., R],
        diagnostic: bool = False,
    ) -> R:
        """Run a task across the target and assemble the size-limited response."""
        target_type, devices = resolved
        runnable = {
            device.name: device for device in devices if device.name not in self.connection_errors
        }

        async def run(task: Task) -> Result[list[DeviceResult]]:
            """Execute one host's task and capture expected failures."""
            device = runnable[task.host.name]
            try:
                payload = await work(task, device)
            except (AppError, EapiError) as error:
                payload = [failure(device, error, fallback)]
            return Result(host=task.host, result=payload)

        selected = self.nornir.filter(filter_func=lambda host: host.name in runnable)
        if diagnostic:
            selected = Nornir(
                inventory=selected.inventory,
                config=self.nornir.config,
                runner=AsyncioRunner(max(1, len(runnable))),
            )
        timeout = deadline_ms / 1000 if deadline_ms is not None else None
        try:
            async with asyncio.timeout(timeout):
                outcomes = (
                    await selected.arun(run, name=operation, on_failed=True) if runnable else {}
                )
        except TimeoutError as error:
            raise AppError("operation_timeout", f"{operation} exceeded {deadline_ms} ms") from error

        results = []
        for device in devices:
            if device.name in self.connection_errors:
                results.append(failure(device, self.connection_errors[device.name], fallback))
                continue
            outcome = outcomes[device.name][0]
            if outcome.exception:
                results.append(failure(device, outcome.exception, fallback))
            else:
                results.extend(outcome.result)
        success_count = sum(entry.status == "success" for entry in results)
        result = response(
            target=target,
            target_type=target_type,
            resolved_devices=[device.name for device in devices],
            summary=ResultSummary(
                total_count=len(results),
                success_count=success_count,
                failed_count=len(results) - success_count,
            ),
            results=results,
        )
        size = len(result.model_dump_json().encode())
        if size > self.config.max_response_size_bytes:
            raise AppError(
                "response_size_exceeded",
                f"{operation} response exceeds maxResponseSizeBytes; narrow the request",
            )
        return result

    def info(self, capacity: CapacitySnapshot | None = None) -> ServerInfo:
        """Build the server report for the active runtime."""
        return server_info(self.config, self.inventory, self.instance_id, self.started_at, capacity)


def server_info(
    config: Config,
    inventory: Inventory | None,
    instance_id: str | None = None,
    started_at: str | None = None,
    capacity: CapacitySnapshot | None = None,
) -> ServerInfo:
    """Build the sanitized capability and configuration report."""
    return ServerInfo(
        server_name=NAME,
        server_version=VERSION,
        instance_id=instance_id or str(uuid4()),
        started_at=started_at or datetime.now(UTC).isoformat(),
        inventory=ServerInventory.model_validate(inventory.summary(), from_attributes=True)
        if inventory is not None
        else ServerInventory(),
        capabilities=ServerCapabilities(
            eapi_version=config.eapi_version,
            privileged_show_commands=config.privileged_show_commands,
        ),
        limits=ServerLimits.model_validate(config, from_attributes=True),
        diagnostics=ServerDiagnostics(capacity=capacity),
        logging=LoggingInfo(actor=config.actor, log_file_configured=config.log_file is not None),
        tls=TLSInfo(custom_ca_configured=config.ca_file is not None),
    )


def failure(
    device: Device,
    error: BaseException,
    fallback: str,
    *,
    destination: str | None = None,
    raw_output: str | None = None,
) -> DeviceFailure:
    """Build a device failure and mask unexpected exceptions."""
    known = isinstance(error, (AppError, EapiError))
    return DeviceFailure(
        inventory_hostname=device.name,
        resolved_endpoint=device.endpoint,
        error_code=error.code if known else fallback,
        message=str(error) if known else "Device operation failed",
        destination=destination,
        raw_output=raw_output,
    )
