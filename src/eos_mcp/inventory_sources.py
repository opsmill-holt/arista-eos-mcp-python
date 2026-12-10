"""Load external Nornir inventories and prepare their hosts for EOS."""

import asyncio
import os
from copy import deepcopy
from importlib import import_module
from importlib.metadata import entry_points
from ipaddress import ip_interface
from pathlib import Path
from typing import Any

from nornir.core.configuration import Config as NornirConfig
from nornir.core.configuration import InventoryConfig
from nornir.core.inventory import Defaults, Group, Host, Inventory
from nornir.core.plugins.inventory import InventoryPluginRegister
from nornir.init_nornir import aload_inventory

from .config import AppError, RemoteInventory
from .inventory import EosInventory, InventoryVariables, Vars, parse_inventory, prepare_inventory

PLUGIN_GROUP = "nornir.plugins.inventory"
TOKEN_OPTIONS = {
    "netbox": ("nb_token", "NB_TOKEN"),
    "infrahub": ("token", "INFRAHUB_API_TOKEN"),
    "nautobot": ("nautobot_token", "NAUTOBOT_TOKEN"),
}
EOS_PLATFORMS = {"eos", "arista_eos", "arista-eos", "arista eos", "ceos", "veos"}
INVENTORY_KEYS = InventoryVariables.model_fields.keys()
NATIVE_KEYS = {
    "hostname": "ansible_host",
    "platform": "ansible_network_os",
    "username": "ansible_user",
    "password": "ansible_password",
    "port": "ansible_httpapi_port",
}


class NetBoxSource:
    """Run NetBoxInventory2 with the header expected by NetBox v2 tokens."""

    def __init__(self, **options: Any):
        """Build the NetBox plugin and select the token's authorization scheme."""
        module = import_module("nornir_netbox.plugins.inventory.netbox")
        self.plugin = module.NetBoxInventory2(**options)
        token = options["nb_token"]
        if token.startswith("nbt_"):
            self.plugin.session.headers["Authorization"] = f"Bearer {token}"

    def load(self) -> Inventory:
        """Fetch the NetBox inventory and close the HTTP session."""
        with self.plugin.session:
            return self.plugin.load()


def load_inventory(source: str | RemoteInventory | None) -> EosInventory:
    """Load a local YAML inventory or fetch a remote Nornir inventory."""
    if isinstance(source, str):
        return parse_inventory(Path(source))
    if source is None:
        raise AppError(
            "inventory_path_missing", "Provide --inventory or set inventory in the config file"
        )
    return asyncio.run(load_remote_inventory(source))


async def load_remote_inventory(source: RemoteInventory) -> EosInventory:
    """Resolve credentials and load the configured Nornir inventory plugin."""
    installed = list(entry_points(group=PLUGIN_GROUP, name=source.plugin))
    if len(installed) != 1:
        message = (
            f"Install the {source.source} extra to use {source.plugin}"
            if not installed
            else f"Multiple installed Nornir entry points provide {source.plugin}"
        )
        raise AppError("inventory_plugin_unavailable", message)

    options = deepcopy(source.options)
    token_key, default_env = TOKEN_OPTIONS[source.source]
    if source.token_env is not None or not options.get(token_key):
        env = source.token_env or default_env
        if not (token := os.environ.get(env)):
            raise AppError(
                "inventory_token_missing", f"Set {env} to an API token for {source.plugin}"
            )
        options[token_key] = token

    if source.source == "netbox":
        options["use_platform_slug"] = options.get(
            "use_platform_slug", not options.get("use_platform_napalm_driver", False)
        )
        # The NetBox plugin appends API paths to the instance URL.
        if url := options.get("nb_url") or os.environ.get("NB_URL"):
            if not isinstance(url, str):
                raise AppError("config_schema_invalid", "inventory.options.nb_url must be a URL")
            options["nb_url"] = url.rstrip("/")
    elif source.source == "nautobot":
        # The plugin requires the argument even when it reads NAUTOBOT_URL.
        options.setdefault("nautobot_url", None)

    try:
        plugin_name = source.plugin
        if source.source == "netbox":
            plugin_name = "EOSMCPNetBoxInventory"
            InventoryPluginRegister.register(plugin_name, NetBoxSource)
        elif source.source == "nautobot":
            from .nautobot_inventory import NautobotSource

            plugin_name = "EOSMCPNautobotInventory"
            InventoryPluginRegister.register(plugin_name, NautobotSource)
        else:
            InventoryPluginRegister.register(plugin_name, installed[0].load())
        config = NornirConfig(inventory=InventoryConfig(plugin=plugin_name, options=options))
        inventory = await aload_inventory(config)
    except Exception as error:
        # Plugin exceptions may include raw HTTP responses or configuration, including credentials.
        raise AppError(
            "inventory_source_load_failed",
            f"{source.plugin} could not load inventory ({type(error).__name__}). Check the source settings and API access.",
        ) from None
    for name in (*inventory.groups, *inventory.hosts):
        check_name(name)

    def variables_for(element: Defaults | Host) -> Vars:
        """Read source-specific EOS variables without changing native attributes."""
        is_device = isinstance(element, Host) and not isinstance(element, Group)
        variables = element_vars(element, skip_null_data=is_device and source.source == "netbox")
        if is_device and source.source == "infrahub":
            variables.update(infrahub_vars(element, source))
        return variables

    return prepare_inventory(inventory, None, source.source, variables_for)


def check_name(name: str) -> None:
    """Validate a name supplied by an inventory plugin."""
    if (
        not isinstance(name, str)
        or not name.strip()
        or any(ord(char) < 32 or ord(char) == 127 for char in name)
    ):
        raise AppError(
            "inventory_name_invalid",
            "Nornir host and group names must be nonempty and contain no control characters",
        )


def element_vars(element: Defaults | Host, *, skip_null_data: bool = False) -> Vars:
    """Extract an inventory element's local connection and policy values."""
    variables = {}
    for native, compatible in NATIVE_KEYS.items():
        value = object.__getattribute__(element, native)  # Bypass native inheritance here.
        if value is not None:
            variables[compatible] = normalize_native(native, value)
    data = element.data
    custom = data.get("custom_fields")
    if isinstance(custom, dict):
        variables.update(
            {key: custom[key] for key in INVENTORY_KEYS & custom.keys() if custom[key] is not None}
        )
    variables.update(
        {
            key: data[key]
            for key in INVENTORY_KEYS & data.keys()
            if not skip_null_data or data[key] is not None
        }
    )
    return variables


def normalize_native(key: str, value: Any) -> Any:
    """Translate a native platform or address into its EOS inventory form."""
    if key == "platform" and isinstance(value, str) and value.strip().casefold() in EOS_PLATFORMS:
        return "eos"
    if key == "hostname" and isinstance(value, str) and "/" in value:
        try:
            return str(ip_interface(value).ip)
        except ValueError:
            pass
    return value


def infrahub_vars(host: Host, source: RemoteInventory) -> Vars:
    """Resolve explicit mappings from the current node, including EOS inventory variables."""
    node = host.data.get("InfrahubNode")
    if node is None:
        return {}
    module = import_module("nornir_infrahub.plugins.inventory.infrahub")
    variables = {}
    for mapping in source.options.get("schema_mappings") or []:
        name = mapping["name"]
        if name not in NATIVE_KEYS and name not in INVENTORY_KEYS:
            continue
        key = NATIVE_KEYS.get(name, name)
        try:
            value = module.resolve_node_mapping(node, mapping["mapping"].split("."))
            if value is None:
                raise ValueError("Mapped value is empty")
        except Exception:
            raise AppError(
                "inventory_remote_mapping_invalid",
                f"Infrahub could not resolve the {key} mapping for host {host.name}",
            ) from None
        variables[key] = normalize_native(name, value)
    return variables
