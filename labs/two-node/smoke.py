# /// script
# requires-python = ">=3.14"
# dependencies = ["fastmcp==4.2.7a3"]
# ///

"""Check an EOS MCP stdio server against the running two-switch lab."""

import argparse
import asyncio
import os
from pathlib import Path
from typing import Any

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

INVENTORY = Path(__file__).with_name("inventory.yml")
HOSTS = ["eos1", "eos2"]


def require(condition: bool, message: str) -> None:
    """Fail the smoke check with an actionable message."""
    if not condition:
        raise RuntimeError(message)


async def call(client: Client, name: str, **arguments: Any) -> dict[str, Any]:
    """Call an MCP tool and require a structured response."""
    result = await client.call_tool(f"eos_{name}", arguments)
    payload = result.structured_content
    if not isinstance(payload, dict):
        raise RuntimeError(f"{name}: structured result missing")
    return payload


def check_devices(payload: dict[str, Any], hosts: list[str]) -> list[dict[str, Any]]:
    """Verify target order and successful responses for the expected devices."""
    require(payload["resolved_devices"] == hosts, f"Unexpected devices: {payload}")
    results = payload["results"]
    require(len(results) == len(hosts), f"Unexpected number of results: {payload}")
    for result, host in zip(results, hosts, strict=True):
        require(result["inventory_hostname"] == host, f"Unexpected host: {result}")
        require(
            result["status"] == "success",
            f"{host}: {result.get('error_code')} {result.get('message')}",
        )
    return results


async def smoke(command: list[str]) -> None:
    """Exercise the EOS tools against the running two-switch lab."""
    transport = StdioTransport(
        command[0],
        [*command[1:], "serve", "--inventory", str(INVENTORY)],
        env={"EOS_MCP_LAB_PASSWORD": os.environ.get("EOS_MCP_LAB_PASSWORD", "admin")},
    )
    async with Client(transport, timeout=30) as client:
        for name, arguments in [
            ("probe_devices", {}),
            ("get_facts", {}),
            ("run_show", {"commands": ["show version", "show ip interface brief"]}),
            ("show_logging", {"message_count": 5}),
            ("get_running_config", {"section": "interface Ethernet1"}),
        ]:
            check_devices(await call(client, name, target="switches", **arguments), HOSTS)
            print(f"PASS {name} on both switches", flush=True)

        info = await call(client, "get_server_info")
        require(bool(info.get("capabilities")), "get_server_info: capabilities missing")
        inventory = await call(client, "list_inventory")
        require(
            {host["inventory_hostname"] for host in inventory["hosts"]} == set(HOSTS),
            "list_inventory: expected both switches",
        )
        print("PASS server info and inventory", flush=True)

        for host, peer in [("eos1", "192.0.2.2"), ("eos2", "192.0.2.1")]:
            payload = await call(client, "ping", target=host, destinations=[peer], count=2)
            (result,) = check_devices(payload, [host])
            require(
                result["finding"]["reachability"] == "reachable",
                f"Ping failed: {result}",
            )
        print("PASS ping across Ethernet1 in both directions", flush=True)

        payload = await call(
            client, "run_show", target="switches", command="show event-monitor route"
        )
        check_devices(payload, HOSTS)
        print("PASS Event Monitor", flush=True)

        payload = await call(
            client,
            "packet_capture",
            target="eos1",
            interface="Ethernet1",
            filter="tcp port 179",
            packet_count=1,
            window_seconds=2,
        )
        (result,) = check_devices(payload, ["eos1"])
        require(result["finding"]["capture"] == "unfilled", f"Unexpected finding: {result}")
        print("PASS bounded packet capture with no matching traffic", flush=True)

        async def send_capture_traffic() -> None:
            """Generate ICMP traffic from the peer during capture."""
            await asyncio.sleep(1)
            payload = await call(client, "ping", target="eos2", destinations=["192.0.2.1"], count=3)
            check_devices(payload, ["eos2"])

        async with asyncio.TaskGroup() as tasks:
            capture = tasks.create_task(
                call(
                    client,
                    "packet_capture",
                    target="eos1",
                    interface="Ethernet1",
                    filter="icmp and host 192.0.2.2",
                    packet_count=1,
                    window_seconds=10,
                )
            )
            tasks.create_task(send_capture_traffic())
        (result,) = check_devices(capture.result(), ["eos1"])
        finding = result["finding"]
        require(
            finding["capture"] == "complete"
            and any(
                "192.0.2.2 > 192.0.2.1: ICMP echo request" in line for line in finding["packets"]
            ),
            f"Unexpected finding: {finding}",
        )
        print("PASS packet capture of peer-generated ICMP", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Server executable and any prefix arguments",
    )
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("provide a server executable")
    asyncio.run(smoke(command))
