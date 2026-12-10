import asyncio
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastmcp import Client
from nornir.core.task import Task
from nornir_eos_eapi import CommandResult, EapiConnection, EapiError, OutputMode

from eos_mcp.config import AppError, Config
from eos_mcp.diagnostics import Diagnostics
from eos_mcp.inventory import device_policy, parse_inventory
from eos_mcp.runtime import Runtime
from eos_mcp.server import create_server


def inventory_file(tmp_path: Path, text: str) -> Path:
    """Write an inventory fixture to a temporary file."""
    path = tmp_path / "inventory.yml"
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def runtime(tmp_path: Path) -> Runtime:
    """Create a runtime with a mixed-permission test inventory."""
    path = inventory_file(
        tmp_path,
        """\
version: 1
vars:
  ansible_network_os: eos
  ansible_user: lab
  ansible_password: disposable-test-password
hosts:
  eos1: {}
  eos2: {}
  denied:
    mcp_read_allowed: false
groups:
  switches:
    hosts: [eos1, eos2]
  mixed:
    hosts: [eos1, denied]
""",
    )
    config = Config.model_validate({"diagnostics": {"overallOperationTimeoutMs": 150}})
    return Runtime(config, parse_inventory(path))


def test_inventory_validates_nested_inheritance(tmp_path: Path) -> None:
    """Check host and policy inheritance in canonical YAML."""
    path = inventory_file(
        tmp_path,
        """\
all:
  vars:
    ansible_network_os: eos
    ansible_user: shared
    ansible_password: disposable-test-password
  children:
    parent:
      vars:
        mcp_read_allowed: false
        mcp_user: readonly
      children:
        child:
          vars:
            mcp_read_allowed: true
          hosts:
            leaf:
              ansible_user: configured
""",
    )
    inventory = parse_inventory(path)
    host = inventory.native.hosts["leaf"]
    leaf = device_policy(host)
    assert leaf.read_allowed
    assert leaf.variables.mcp_user == "readonly"
    assert leaf.variables.ansible_password is not None
    assert "disposable-test-password" not in repr(leaf.variables)
    view = inventory.view()
    assert "disposable-test-password" not in view.model_dump_json()
    assert inventory.target("parent") == ("group", [host])
    assert inventory.target("all") == ("group", [host])
    assert inventory.native.children_of_group("parent") == {host}
    assert view.hosts[0].group_memberships == ["child", "parent"]


def test_inventory_prefers_deeper_group_across_branches(tmp_path: Path) -> None:
    """Apply depth precedence when native group order would deny a host."""
    inventory = parse_inventory(
        inventory_file(
            tmp_path,
            """\
vars: {ansible_network_os: eos}
hosts: {leaf: {}}
groups:
  shallow: {hosts: [leaf], vars: {mcp_read_allowed: false}}
  parent: {children: [deep]}
  deep: {hosts: [leaf], vars: {mcp_read_allowed: true}}
""",
        )
    )
    host = inventory.native.hosts["leaf"]
    assert host["mcp_read_allowed"] is False
    assert device_policy(host).read_allowed is True
    assert inventory.target("parent") == ("group", [host])


@pytest.mark.parametrize(
    ("document", "code"),
    [
        ("hosts: {}\nhosts: {}\n", "inventory_invalid_yaml"),
        ("groups:\n  a: {children: [b]}\n  b: {children: [a]}\n", "inventory_group_cycle"),
        ("vars: {mcp_user: lab}\n", "inventory_var_unsupported"),
        (
            "hosts: {leaf: {}}\ngroups:\n  a: {hosts: [leaf], vars: {ansible_host: a}}\n"
            "  b: {hosts: [leaf], vars: {ansible_host: b}}\n",
            "inventory_same_level_conflict",
        ),
    ],
)
def test_inventory_rejects_bad_input(tmp_path: Path, document: str, code: str) -> None:
    """Check the error code for each invalid inventory fixture."""
    with pytest.raises(AppError) as error:
        parse_inventory(inventory_file(tmp_path, document))
    assert error.value.code == code


def test_mcp_rejects_before_dispatch_and_preserves_partial_success(
    runtime: Runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify tool validation, partial success, and shutdown over MCP."""
    calls: list[str] = []
    failing = True

    class Connection:
        def __init__(self, host: str):
            """Bind the fake connection to one fixture host."""
            self.host = host

        async def run(
            self, commands: list[str], mode: OutputMode, **kwargs: Any
        ) -> list[CommandResult]:
            """Record a read and simulate a device failure when requested."""
            calls.append(self.host)
            if self.host == "eos2" and failing:
                raise EapiError("eapi_http_error", "EOS eAPI returned HTTP 401")
            return [
                CommandResult(
                    command=commands[0], output_format="json", output={"modelName": "cEOS"}
                )
            ]

    async def connect(task: Task) -> Connection:
        """Return a fake connection for the Nornir task host."""
        return Connection(task.host.name)

    monkeypatch.setattr(runtime, "connection", connect)
    close_connections = AsyncMock()
    monkeypatch.setattr(runtime.nornir, "aclose_connections", close_connections)

    async def run() -> None:
        """Call the tools through an in-memory FastMCP client."""
        nonlocal failing
        async with Client(create_server(runtime)) as client:
            tools = {tool.name: tool for tool in await client.list_tools()}
            assert len(tools) == 10
            assert tools["eos_ping"].annotations.open_world_hint is True
            assert tools["eos_get_facts"].annotations.open_world_hint is False
            assert tools["eos_get_facts"].output_schema is None
            assert tools["eos_list_inventory"].output_schema is None
            preview = await client.call_tool(
                "eos_preview_target", {"target": "mixed", "operation": "ping"}
            )
            assert preview.structured_content["allowed"] is False
            assert preview.structured_content["resolved_devices"] == ["denied", "eos1"]
            rejected = await client.call_tool(
                "eos_probe_devices", {"target": "mixed"}, raise_on_error=False
            )
            assert rejected.is_error
            assert rejected.content[0].text.startswith("[policy_denied]")
            for name, args in [
                ("eos_run_show", {"target": "eos1", "command": None}),
                ("eos_run_show", {"target": "eos1", "command": "configure terminal"}),
                ("eos_run_show", {"target": "eos1", "command": "show event-monitor sq VACUUM"}),
                (
                    "eos_run_show",
                    {"target": "eos1", "commands": ["show version", "show event-monitor route"]},
                ),
                ("eos_get_running_config", {"target": "switches"}),
                ("eos_ping", {"target": "eos1", "destinations": ["::1", "::0:1"]}),
                (
                    "eos_packet_capture",
                    {"target": "eos1", "interface": "Ethernet1", "vrf": "unsafe"},
                ),
            ]:
                result = await client.call_tool(name, args, raise_on_error=False)
                assert result.is_error, (name, args, result)
            assert not calls

            result = await client.call_tool("eos_get_facts", {"target": "switches"})
            payload = result.structured_content
            assert json.loads(result.content[0].text) == payload
            assert payload["summary"] == {"total_count": 2, "success_count": 1, "failed_count": 1}
            assert payload["results"][0]["facts"]["model"] == "cEOS"
            assert payload["results"][1]["error_code"] == "eapi_http_error"
            assert "disposable-test-password" not in json.dumps(payload)

            failing = False
            result = await client.call_tool("eos_get_facts", {"target": "switches"})
            assert result.structured_content["summary"]["success_count"] == 2

    asyncio.run(run())
    close_connections.assert_awaited_once_with(on_good=True, on_failed=True)


def test_timed_out_diagnostic_holds_slot_until_late_confirmation(
    runtime: Runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Check reservation retention and release after a late reply."""

    async def run() -> None:
        """Control the response timing for a diagnostic request."""
        started, finish = asyncio.Event(), asyncio.Event()

        class Connection:
            async def run(self, *args: Any, **kwargs: Any) -> list[CommandResult]:
                """Wait for the test to release a successful ping response."""
                started.set()
                await finish.wait()
                return [
                    CommandResult(
                        command="ping",
                        output_format="text",
                        output="1 packets transmitted, 1 received, 0% packet loss\n",
                    )
                ]

        async def connect(task: Task) -> Connection:
            """Supply the delayed diagnostic connection."""
            assert task.host is runtime.nornir.inventory.hosts["eos1"]
            assert task.nornir.data is runtime.nornir.data
            return Connection()

        monkeypatch.setattr(runtime, "connection", connect)
        runtime.nornir.data.failed_hosts.add("eos1")
        diagnostics = Diagnostics(runtime)
        try:
            pending = asyncio.create_task(
                diagnostics.ping("eos1", ["127.0.0.1"], 1, None, None, False)
            )
            await asyncio.wait_for(started.wait(), 1)
            assert runtime.capacity.snapshot().active_count == 1
            with pytest.raises(AppError) as error:
                await pending
            assert error.value.code == "operation_timeout"
            state = runtime.capacity.snapshot()
            assert state.uncertain_count == 1
            assert state.reservations[0].reason_code == "operation_timeout"

            finish.set()
            await asyncio.gather(*runtime.diagnostic_tasks)
            assert runtime.capacity.snapshot().reservations == []
        finally:
            await runtime.aclose()

    asyncio.run(run())


def test_connection_entry_point_is_registered() -> None:
    """Verify discovery of the standalone asyncio connection plugin."""
    from importlib.metadata import entry_points

    (plugin,) = entry_points(group="nornir.plugins.capability_connections", name="eos_eapi")
    assert plugin.load() is EapiConnection
    assert plugin.load()().get_capabilities() == {"asyncio"}
