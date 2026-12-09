"""FastMCP stdio boundary."""

import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import aclosing
from functools import wraps
from typing import Annotated

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.lifespan import lifespan
from fastmcp.tools import ToolResult
from mcp_types import ToolAnnotations
from nornir_eos_eapi import OutputMode
from pydantic import BaseModel, BeforeValidator, Field
from pydantic.json_schema import SkipJsonSchema

from .config import AppError, NonEmpty, Positive
from .diagnostics import Diagnostics
from .models import (
    DiagnosticResult,
    LoggingResult,
    Operation,
    RunningConfigResult,
    Severity,
    ShowResult,
    TargetResult,
)
from .reads import Reads
from .runtime import NAME, VERSION, Runtime


def reject_explicit_null(value: object) -> object:
    """Reject explicit nulls for optional MCP inputs."""
    if value is None:
        raise ValueError("Optional arguments must be omitted when unset")
    return value


type Omittable[T] = Annotated[T | SkipJsonSchema[None], BeforeValidator(reject_explicit_null)]


Target = Annotated[NonEmpty, Field(description="Inventory host or group name")]
READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=False)
READ_ONLY_OPEN_WORLD = ToolAnnotations(read_only_hint=True, open_world_hint=True)


def json_result(payload: BaseModel) -> ToolResult:
    """Preserve both representations of the upstream MCP result."""
    data = payload.model_dump(mode="json")
    return ToolResult(
        content=json.dumps(data, indent=2, ensure_ascii=False),
        structured_content=data,
    )


def expose[**P](operation: Callable[P, Awaitable[BaseModel]]) -> Callable[P, Awaitable[ToolResult]]:
    """Preserve the tool's signature for FastMCP schema generation."""

    @wraps(operation)
    async def wrapped(*args: P.args, **kwargs: P.kwargs) -> ToolResult:
        """Run the operation and translate application errors for MCP clients."""
        try:
            payload = await operation(*args, **kwargs)
        except AppError as error:
            raise ToolError(f"[{error.code}] {error}", log_level=logging.DEBUG) from None
        return json_result(payload)

    return wrapped


def create_server(runtime: Runtime) -> FastMCP:
    """Expose the EOS runtime as MCP tools and close it with the server."""
    reads = Reads(runtime)
    diagnostics = Diagnostics(runtime)

    @lifespan
    async def manage_runtime(_: FastMCP) -> AsyncIterator[None]:
        """Close the runtime when the FastMCP server stops."""
        async with aclosing(runtime):
            yield

    mcp = FastMCP(
        NAME,
        version=VERSION,
        strict_input_validation=True,
        lifespan=manage_runtime,
        mask_error_details=True,
    )

    # Keep these in-memory reads on the loop that owns the diagnostic reservations.
    @mcp.tool(annotations=READ_ONLY, run_in_thread=False)
    def eos_get_server_info() -> ToolResult:
        """Return sanitized server capabilities, settings, inventory and diagnostic capacity."""
        return json_result(runtime.info(runtime.capacity.snapshot()))

    @mcp.tool(annotations=READ_ONLY, run_in_thread=False)
    def eos_list_inventory(include_ineligible: bool = False) -> ToolResult:
        """List inventory hosts and groups with their effective access permissions."""
        return json_result(runtime.inventory.view(include_ineligible))

    @mcp.tool(annotations=READ_ONLY, run_in_thread=False)
    def eos_preview_target(target: Target, operation: Operation = "read") -> ToolResult:
        """Preview a target's inventory expansion and static access decision without contacting devices."""
        return json_result(runtime.preview(target, operation))

    @mcp.tool(output_schema=None, annotations=READ_ONLY)
    @expose
    async def eos_probe_devices(target: Target, include_raw: bool = False) -> TargetResult:
        """Check eAPI connectivity, authentication and show command execution for each target device."""
        return await reads.version(target, include_raw, facts=False)

    @mcp.tool(output_schema=None, annotations=READ_ONLY)
    @expose
    async def eos_get_facts(target: Target, include_raw: bool = False) -> TargetResult:
        """Collect core EOS version and hardware facts from the devices in a target."""
        return await reads.version(target, include_raw, facts=True)

    @mcp.tool(output_schema=None, annotations=READ_ONLY)
    @expose
    async def eos_run_show(
        target: Target,
        command: Omittable[NonEmpty] = None,
        commands: Omittable[list[NonEmpty]] = None,
        output_format: OutputMode = "auto",
        include_raw: bool = False,
    ) -> ShowResult:
        """Run EOS show commands and return JSON or text output.

        Provide exactly one of command or commands. In auto mode, the server
        uses text when EOS reports that JSON output is unavailable.
        """
        return await reads.show(target, command, commands, output_format, include_raw)

    @mcp.tool(output_schema=None, annotations=READ_ONLY)
    @expose
    async def eos_show_logging(
        target: Target,
        minimum_severity: Severity = "warnings",
        message_count: Annotated[int, Field(ge=1, le=9999)] = 100,
    ) -> LoggingResult:
        """Read a bounded number of EOS log messages at the threshold severity or higher."""
        return await reads.logging(target, minimum_severity, message_count)

    @mcp.tool(output_schema=None, annotations=READ_ONLY)
    @expose
    async def eos_get_running_config(
        target: Target, section: Omittable[NonEmpty] = None
    ) -> RunningConfigResult:
        """Read the running configuration. Group targets require a section selector."""
        return await reads.running_config(target, section)

    @mcp.tool(output_schema=None, annotations=READ_ONLY_OPEN_WORLD)
    @expose
    async def eos_ping(
        target: Target,
        destinations: Annotated[list[NonEmpty], Field(min_length=1)],
        count: Omittable[Positive] = None,
        vrf: Omittable[NonEmpty] = None,
        source: Omittable[NonEmpty] = None,
        include_raw: bool = False,
    ) -> DiagnosticResult:
        """Run bounded ping from each device to one or more unicast IP literals.

        Destinations must be unique. A source address must use the same address
        family as every destination. Inventory policy applies to the devices
        doing the ping.
        """
        return await diagnostics.ping(target, destinations, count, vrf, source, include_raw)

    @mcp.tool(output_schema=None, annotations=READ_ONLY)
    @expose
    async def eos_packet_capture(
        target: Target,
        interface: NonEmpty,
        vrf: Omittable[NonEmpty] = None,
        filter: Omittable[NonEmpty] = None,
        packet_count: Omittable[Positive] = None,
        window_seconds: Omittable[Positive] = None,
    ) -> DiagnosticResult:
        """Capture a bounded number of control-plane packets on one EOS interface.

        Use a full EOS interface name or any. A VRF can be supplied with any.
        The optional filter uses pcap syntax.
        """
        return await diagnostics.capture(
            target, interface, vrf, filter, packet_count, window_seconds
        )

    return mcp
