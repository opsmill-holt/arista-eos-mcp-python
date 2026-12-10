"""CLI entry point for stdio serving and operator checks."""

import asyncio
import sys
from contextlib import aclosing
from pathlib import Path
from typing import Annotated

from cyclopts import App, Parameter
from pydantic import BaseModel

from .config import AppError, Config, RemoteInventory, load_config
from .inventory import EosInventory
from .inventory_sources import load_inventory
from .models import InventoryValidation, TargetResult
from .reads import Reads
from .runtime import NAME, VERSION, Runtime, server_info
from .server import create_server

ConfigPath = Annotated[Path | None, Parameter(help="Server YAML configuration file.")]
InventoryPath = Annotated[Path | None, Parameter(help="Local inventory YAML file.")]
JsonOutput = Annotated[bool, Parameter(name="--json", help="Write the result as JSON.")]

app = App(
    name=NAME,
    help="MCP server for Arista EOS eAPI.",
    version=f"{NAME} v{VERSION}",
    version_flags=("--version", "-V"),
    default_parameter=Parameter(negative=False),
    result_action="return_int_as_exit_code_else_zero",
)


def print_json(payload: BaseModel) -> None:
    """Write a typed result as pretty-printed JSON."""
    print(payload.model_dump_json(indent=2))


def require_inventory(
    config: Config, *, code: str = "cli_missing_inventory"
) -> str | RemoteInventory:
    """Return the configured source or report how to supply one."""
    if config.inventory is None:
        raise AppError(code, "Provide --inventory or set inventory in the config file")
    return config.inventory


@app.command
@app.default
def serve(
    *,
    config: ConfigPath = None,
    inventory: InventoryPath = None,
    actor: Annotated[str | None, Parameter(help="Actor label for server metadata.")] = None,
) -> int:
    """Run the MCP server over stdio. This is the default command."""
    settings = load_config(config, inventory, actor)
    runtime = Runtime(settings, load_inventory(require_inventory(settings)))
    create_server(runtime).run(transport="stdio", show_banner=False)
    return 0


@app.command
def validate_inventory(
    *,
    config: ConfigPath = None,
    inventory: InventoryPath = None,
    inventory_only: Annotated[bool, Parameter(help="Skip startup connection validation.")] = False,
    json_output: JsonOutput = False,
) -> int:
    """Validate the selected inventory and report any configuration issues."""
    settings = load_config(config, inventory)
    source = require_inventory(settings, code="inventory_path_missing")
    note = "Inventory-only mode skips startup connection validation."
    loaded: EosInventory | None = None
    errors = []
    try:
        loaded = load_inventory(source)
    except AppError as error:
        errors = [error.details()]
        if not inventory_only:
            note = "Effective validation stopped before startup connection checks due to inventory errors."
    if loaded is not None and not inventory_only:
        runtime = Runtime(settings, loaded, validate=False)
        errors = [error.details() for error in runtime.connection_errors.values()]
        note = "Effective validation included startup connection checks for EOS-eligible hosts."

    summary = loaded.summary() if loaded else None
    if json_output:
        print_json(
            InventoryValidation(
                ok=not errors,
                schema_kind=loaded.schema_kind if loaded else None,
                summary=summary,
                hosts=loaded.view(include_ineligible=True).hosts if loaded else [],
                errors=errors,
                notes=[note],
            )
        )
    elif errors:
        print("Inventory validation failed:", file=sys.stderr)
        for error in errors:
            print(f"- [{error.code}] {error.message}", file=sys.stderr)
        print(f"Note: {note}", file=sys.stderr)
    elif summary is not None:
        print(f"Inventory valid: {summary.basename or summary.schema_kind}")
        print(f"Schema: {summary.schema_kind}")
        print(f"Hosts: {summary.total_hosts}")
        print(f"Groups: {summary.total_groups}")
        print(f"Note: {note}")
    return int(bool(errors))


@app.command
def print_server_info(
    *,
    config: ConfigPath = None,
    inventory: InventoryPath = None,
    json_output: JsonOutput = False,
) -> int:
    """Show the server's capabilities and current configuration."""
    settings = load_config(config, inventory)
    loaded = load_inventory(settings.inventory) if settings.inventory is not None else None
    info = server_info(settings, loaded)
    if json_output:
        print_json(info)
    else:
        print(f"Server: {NAME} {VERSION}")
        print(f"Mode: {info.runtime_mode}")
        print(f"Inventory: {info.inventory.basename or info.inventory.schema_kind or '(none)'}")
        print(f"Read timeout (ms): {settings.read_timeout_ms}")
    return 0


async def probe_devices(runtime: Runtime, target: str) -> TargetResult:
    """Probe the target devices and close runtime resources."""
    async with aclosing(runtime):
        return await Reads(runtime).version(target, False, facts=False)


@app.command
def probe(
    *,
    target: Annotated[str, Parameter(help="Inventory host or group to probe.")],
    config: ConfigPath = None,
    inventory: InventoryPath = None,
    json_output: JsonOutput = False,
) -> int:
    """Check that the server can connect to and query the target devices."""
    settings = load_config(config, inventory)
    runtime = Runtime(settings, load_inventory(require_inventory(settings)), validate=False)
    result = asyncio.run(probe_devices(runtime, target))
    if json_output:
        print_json(result)
    else:
        summary = result.summary
        print(f"Probe target: {result.target}")
        print(f"Devices: {summary.success_count}/{summary.total_count} succeeded")
        for entry in result.results:
            detail = f" - {entry.message}" if entry.status == "failed" else ""
            print(f"- {entry.inventory_hostname}: {entry.status}{detail}")
    return int(bool(result.summary.failed_count))


def main(argv: list[str] | None = None) -> int:
    """Run the requested CLI command and return its exit status."""
    try:
        return app(argv)
    except AppError as error:
        print(f"[{error.code}] {error}", file=sys.stderr)
        return 1
