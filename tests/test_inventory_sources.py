import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from nornir_eos_eapi import CONNECTION_NAME

from eos_mcp.cli import main
from eos_mcp.config import AppError, RemoteInventory, load_config
from eos_mcp.inventory import device_policy
from eos_mcp.inventory_sources import load_inventory
from eos_mcp.runtime import Runtime


@pytest.mark.parametrize(
    ("token", "authorization"),
    [
        ("legacy-test-token", "Token legacy-test-token"),
        ("nbt_test.token", "Bearer nbt_test.token"),
    ],
)
def test_netbox_plugin_loads_over_http(
    token: str,
    authorization: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify NetBox token schemes and imported inventory policy."""
    pytest.importorskip("nornir_netbox")
    seen = []

    class NetBoxAPI(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            """Serve a small NetBox device inventory."""
            request = urlsplit(self.path)
            seen.append((request.path, parse_qs(request.query), self.headers["Authorization"]))
            records = [
                {
                    "name": "leaf1",
                    "primary_ip": {"address": "192.0.2.1/24"},
                    "platform": {"name": "Arista EOS", "slug": "arista-eos"},
                    "site": {"slug": "test"},
                    "custom_fields": {"mcp_diagnostics_allowed": False},
                },
                {
                    "name": "router",
                    "primary_ip": {"address": "192.0.2.5/24"},
                    "platform": {"name": "Other", "slug": "other"},
                    "site": {"slug": "test"},
                    "custom_fields": {},
                },
            ]
            body = json.dumps({"results": records, "next": None}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            """Keep fixture HTTP traffic out of the test output."""
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), NetBoxAPI) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            config_path = tmp_path / "server.yml"
            config_path.write_text(
                f"""\
inventory:
  plugin: NetBoxInventory2
  tokenEnv: TEST_NB_TOKEN
  options:
    nb_url: http://127.0.0.1:{server.server_port}/
    filter_parameters:
      status: active
    defaults_file: defaults.yml
""",
                encoding="utf-8",
            )
            (tmp_path / "defaults.yml").write_text(
                "username: lab\ndata:\n  mcp_password_env: EOS_MCP_TEST_PASSWORD\n",
                encoding="utf-8",
            )
            monkeypatch.setenv("TEST_NB_TOKEN", token)
            monkeypatch.setenv("EOS_MCP_TEST_PASSWORD", "private-test-device-pass")
            assert main(["validate-inventory", "--config", str(config_path), "--json"]) == 0
            rendered = capsys.readouterr().out
            result = json.loads(rendered)
            assert result["schemaKind"] == "netbox"
            assert result["summary"]["readAllowedHostCount"] == 1
            by_name = {host["inventory_hostname"]: host for host in result["hosts"]}
            assert by_name["leaf1"]["resolved_endpoint"] == "192.0.2.1"
            assert by_name["leaf1"]["group_memberships"] == ["platform__arista-eos", "site__test"]
            assert by_name["leaf1"]["diagnostics_allowed"] is False
            assert by_name["router"]["eligible"] is False
            assert token not in rendered
            assert "private-test-device-pass" not in rendered
            assert seen == [
                ("/api/dcim/devices/", {"limit": ["0"], "status": ["active"]}, authorization)
            ]
        finally:
            server.shutdown()
            thread.join()


def test_infrahub_plugin_uses_current_node_mappings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject missing mappings without reusing a previous host's endpoint."""
    plugin = pytest.importorskip("nornir_infrahub.plugins.inventory.infrahub")

    def node(name: str, endpoint: str | None, allowed: bool) -> SimpleNamespace:
        """Build a minimal Infrahub node with the mapped fields."""
        return SimpleNamespace(
            _schema=SimpleNamespace(
                relationship_names=set(),
                attribute_names={"name", "management", "os", "allow_reads"},
            ),
            name=SimpleNamespace(value=name),
            management=SimpleNamespace(value=endpoint, _schema=SimpleNamespace(kind="Text")),
            os=SimpleNamespace(value="Arista EOS", _schema=SimpleNamespace(kind="Text")),
            allow_reads=SimpleNamespace(value=allowed, _schema=SimpleNamespace(kind="Boolean")),
            member_of_groups=SimpleNamespace(
                peers=[
                    SimpleNamespace(
                        typename="CoreStandardGroup",
                        peer=SimpleNamespace(name=SimpleNamespace(value="Core switches")),
                    )
                ]
            ),
        )

    records = [node("leaf1", "192.0.2.1/24", True), node("leaf2", "192.0.2.2/24", False)]
    calls = []

    class Client:
        def __init__(self, *, config, address):
            """Set up the schema lookup for the fixture backend."""
            assert address == "https://infrahub.test"
            self.schema = SimpleNamespace(get=lambda **_: SimpleNamespace(relationship_names=set()))

        def filters(self, **filters):
            """Record the source query and return the fixture nodes."""
            calls.append(filters)
            return records

    monkeypatch.setattr(plugin, "InfrahubClientSync", Client)
    monkeypatch.setenv("INFRAHUB_API_TOKEN", "private-test-source-token")
    monkeypatch.setenv("EOS_MCP_TEST_PASSWORD", "private-test-device-pass")
    path = tmp_path / "server.yml"
    path.write_text(
        """\
inventory:
  plugin: InfrahubInventory
  options:
    address: https://infrahub.test
    branch: staging
    host_node:
      kind: InfraDevice
      filters:
        name__value: leaf
    schema_mappings:
      - {name: hostname, mapping: management}
      - {name: platform, mapping: os}
      - {name: mcp_read_allowed, mapping: allow_reads}
defaultConnection:
  ansibleUser: lab
  mcpPasswordEnv: EOS_MCP_TEST_PASSWORD
""",
        encoding="utf-8",
    )
    config = load_config(path)
    inventory = load_inventory(config.inventory)
    runtime = Runtime(config, inventory)
    assert inventory.schema_kind == "infrahub"
    assert runtime.nornir.inventory is inventory.native
    leaf2 = inventory.native.hosts["leaf2"]
    assert leaf2.data["InfrahubNode"] is records[1]
    assert device_policy(leaf2).endpoint == "192.0.2.2"
    assert leaf2.get_connection_parameters(CONNECTION_NAME).hostname == "192.0.2.2"
    error_details = runtime.preview("Core switches", "read").error
    assert error_details is not None and error_details.code == "policy_denied"
    assert runtime.preview("leaf1", "read").allowed is True
    assert calls[0]["branch"] == "staging"
    assert calls[0]["name__value"] == "leaf"
    assert isinstance(config.inventory, RemoteInventory)
    assert "include" not in config.inventory.options["host_node"]

    records[1] = node("leaf2", None, True)
    with pytest.raises(AppError) as error:
        load_inventory(config.inventory)
    assert error.value.code == "inventory_remote_mapping_invalid"
    assert "leaf2" in str(error.value)


def test_nautobot_plugin_loads_over_http(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Fetch native Nautobot hosts and keep API errors off MCP stdout."""
    pytest.importorskip("nornir_nautobot")
    seen = []
    token = "private-test-nautobot-token"

    class NautobotAPI(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            """Serve device records or reject an invalid inventory filter."""
            url = urlsplit(self.path)
            query = parse_qs(url.query)
            seen.append((url.path, query, self.headers["Authorization"]))
            status, payload = (
                (400, {"detail": token})
                if query.get("status") == ["invalid"]
                else (
                    200,
                    {
                        "count": 2,
                        "next": None,
                        "previous": None,
                        "results": [
                            {
                                "id": "1",
                                "name": "leaf1",
                                "primary_ip4": {"address": "192.0.2.1/24"},
                                "primary_ip6": None,
                                "platform": {"network_driver": "arista_eos"},
                                "custom_fields": {
                                    "mcp_diagnostics_allowed": False,
                                    "mcp_read_allowed": None,
                                },
                            },
                            {
                                "id": "2",
                                "name": "router",
                                "primary_ip4": None,
                                "primary_ip6": {"address": "2001:db8::2/64"},
                                "platform": {"network_driver": "ios"},
                                "custom_fields": {},
                            },
                        ],
                    },
                )
            )
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            """Keep fixture HTTP traffic out of the test output."""
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), NautobotAPI) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            monkeypatch.setenv("NAUTOBOT_URL", f"http://127.0.0.1:{server.server_port}")
            monkeypatch.setenv("NAUTOBOT_TOKEN", token)
            monkeypatch.setenv("TEST_NAUTOBOT_TOKEN", token)
            monkeypatch.setenv("EOS_MCP_TEST_PASSWORD", "private-test-device-pass")
            path = tmp_path / "server.yml"
            path.write_text(
                """\
inventory:
  plugin: NautobotInventory
  options:
    filter_parameters:
      status: Active
defaultConnection:
  ansibleUser: lab
  mcpPasswordEnv: EOS_MCP_TEST_PASSWORD
""",
                encoding="utf-8",
            )
            config = load_config(path)
            assert isinstance(config.inventory, RemoteInventory)
            inventory = load_inventory(config.inventory)
            runtime = Runtime(config, inventory)
            assert inventory.schema_kind == "nautobot"
            assert runtime.nornir.inventory is inventory.native
            assert "nautobot" in runtime.info().capabilities.supported_inventory_schemas
            leaf = inventory.native.hosts["leaf1"]
            assert "pynautobot_object" in leaf.data
            assert leaf.get_connection_parameters(CONNECTION_NAME).hostname == "192.0.2.1"
            assert runtime.preview("leaf1", "read").allowed
            assert not runtime.preview("leaf1", "ping").allowed
            router = device_policy(inventory.native.hosts["router"])
            assert router.endpoint == "2001:db8::2"
            assert not router.eligible
            assert seen[0] == (
                "/api/dcim/devices/",
                {"depth": ["1"], "status": ["Active"]},
                f"Token {token}",
            )

            monkeypatch.delenv("NAUTOBOT_TOKEN")
            rejected = RemoteInventory.model_validate(
                {
                    "plugin": "NautobotInventory",
                    "tokenEnv": "TEST_NAUTOBOT_TOKEN",
                    "options": {"filter_parameters": {"status": "invalid"}},
                }
            )
            with pytest.raises(AppError) as error:
                load_inventory(rejected)
            assert error.value.code == "inventory_source_load_failed"
            assert token not in str(error.value)
            assert capsys.readouterr().out == ""
        finally:
            server.shutdown()
            thread.join()


def test_cli_inventory_override_skips_remote_plugin(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify that an explicit YAML path takes precedence."""
    path = tmp_path / "server.yml"
    path.write_text("inventory: {plugin: NetBoxInventory2}\n", encoding="utf-8")
    local = tmp_path / "local.yml"
    local.write_text("hosts: {leaf: {}}\n", encoding="utf-8")
    assert (
        main(["validate-inventory", "--config", str(path), "--inventory", str(local), "--json"])
        == 0
    )
    assert json.loads(capsys.readouterr().out)["schemaKind"] == "simplified-yaml"
