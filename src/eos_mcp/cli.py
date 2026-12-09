"""CLI entry point for stdio serving and operator checks."""

import argparse
import asyncio
import sys
from contextlib import aclosing
from pathlib import Path

from pydantic import BaseModel

from .config import AppError, Config, load_config
from .inventory import Inventory
from .inventory_sources import load_inventory
from .models import InventoryValidation, TargetResult
from .reads import Reads
from .runtime import NAME, VERSION, Runtime, server_info
from .server import create_server


def parser() -> argparse.ArgumentParser:
    """Build the command-line parser and its subcommands."""
    root = argparse.ArgumentParser(
        prog=NAME, description="MCP server for Arista EOS eAPI", suggest_on_error=True
    )
    root.add_argument("-V", "--version", action="version", version=f"{NAME} v{VERSION}")
    commands = root.add_subparsers(dest="command", required=True)
    for name in ("serve", "validate-inventory", "print-server-info", "probe"):
        command = commands.add_parser(name)
        command.add_argument("-V", "--version", action="version", version=f"{NAME} v{VERSION}")
        command.add_argument("--config", type=Path)
        command.add_argument("--inventory", type=Path)
        if name == "serve":
            command.add_argument("--actor")
        else:
            command.add_argument("--json", action="store_true")
        if name == "validate-inventory":
            command.add_argument("--inventory-only", action="store_true")
        if name == "probe":
            command.add_argument("--target", required=True)
    return root


def print_json(payload: BaseModel) -> None:
    """Write a typed result as pretty-printed JSON."""
    print(payload.model_dump_json(indent=2))


def validate_inventory(config: Config, args: argparse.Namespace) -> int:
    """Validate the selected inventory and report any configuration issues."""
    note = "Inventory-only mode skips startup connection validation."
    inventory: Inventory | None = None
    errors = []
    try:
        inventory = load_inventory(config.inventory)
    except AppError as error:
        errors = [error.details()]
        if not args.inventory_only:
            note = "Effective validation stopped before startup connection checks due to inventory errors."
    if inventory and not args.inventory_only:
        runtime = Runtime(config, inventory, validate=False)
        errors = [error.details() for error in runtime.connection_errors.values()]
        note = "Effective validation included startup connection checks for EOS-eligible hosts."

    summary = inventory.summary() if inventory else None
    if args.json:
        print_json(
            InventoryValidation(
                ok=not errors,
                schema_kind=inventory.schema_kind if inventory else None,
                summary=summary,
                hosts=inventory.view(include_ineligible=True).hosts if inventory else [],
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


async def probe(runtime: Runtime, target: str) -> TargetResult:
    """Probe the target devices and close runtime resources."""
    async with aclosing(runtime):
        return await Reads(runtime).version(target, False, facts=False)


def main(argv: list[str] | None = None) -> int:
    """Run the requested CLI command and return its exit status."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments or arguments[0] in {"--config", "--inventory", "--actor"}:
        arguments.insert(0, "serve")
    args = parser().parse_args(arguments)
    try:
        config = load_config(args.config, args.inventory, getattr(args, "actor", None))
        if args.command == "print-server-info":
            inventory = load_inventory(config.inventory) if config.inventory is not None else None
            info = server_info(config, inventory)
            if args.json:
                print_json(info)
            else:
                print(f"Server: {NAME} {VERSION}")
                print(f"Mode: {info.runtime_mode}")
                print(
                    f"Inventory: {info.inventory.basename or info.inventory.schema_kind or '(none)'}"
                )
                print(f"Read timeout (ms): {config.read_timeout_ms}")
            return 0
        if config.inventory is None:
            code = (
                "inventory_path_missing"
                if args.command == "validate-inventory"
                else "cli_missing_inventory"
            )
            raise AppError(code, "Provide --inventory or set inventory in the config file")
        if args.command == "validate-inventory":
            return validate_inventory(config, args)
        inventory = load_inventory(config.inventory)
        runtime = Runtime(config, inventory, validate=args.command == "serve")
        if args.command == "serve":
            create_server(runtime).run(transport="stdio", show_banner=False)
        else:
            result = asyncio.run(probe(runtime, args.target))
            if args.json:
                print_json(result)
            else:
                summary = result.summary
                print(f"Probe target: {result.target}")
                print(f"Devices: {summary.success_count}/{summary.total_count} succeeded")
                for entry in result.results:
                    detail = f" - {entry.message}" if entry.status == "failed" else ""
                    print(f"- {entry.inventory_hostname}: {entry.status}{detail}")
            return int(bool(result.summary.failed_count))
    except AppError as error:
        print(f"[{error.code}] {error}", file=sys.stderr)
        return 1
    return 0
