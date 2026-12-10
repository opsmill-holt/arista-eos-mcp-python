"""Normalize upstream inventory formats and resolve EOS inventory policy."""

import os
import re
from collections import defaultdict
from collections.abc import Callable
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import Annotated, Any, cast

from nornir.core.inventory import ConnectionOptions, Defaults, Group, Groups, Host, Hosts, Inventory
from nornir_eos_eapi import EapiOptions
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator

from .config import AppError, Config, NonEmpty, load_yaml
from .models import (
    GroupView,
    HostView,
    InventorySchema,
    InventorySummary,
    InventoryView,
    Operation,
    TargetType,
)

type Vars = dict[str, Any]
DEVICE_POLICY = "arista_eos_mcp.policy"


class InventoryVariables(BaseModel):
    """Recognized inventory variables with room for upstream extensions."""

    model_config = ConfigDict(extra="allow", strict=True, frozen=True, hide_input_in_errors=True)

    ansible_host: NonEmpty | None = None
    ansible_user: NonEmpty | None = None
    mcp_user: NonEmpty | None = None
    ansible_network_os: NonEmpty | None = None
    mcp_platform: NonEmpty | None = None
    mcp_password_env: NonEmpty | None = None
    ansible_password: Annotated[SecretStr, Field(min_length=1)] | None = None
    ansible_httpapi_port: Annotated[int, Field(ge=1, le=65535)] | None = None
    mcp_read_allowed: bool = True
    mcp_diagnostics_allowed: bool = True
    mcp_packet_capture_allowed: bool = True
    mcp_validate_certs: bool | None = None
    ansible_httpapi_validate_certs: bool | None = None

    @field_validator("*", mode="before")
    @classmethod
    def reject_nulls(cls, value: object) -> object:
        """Reject explicit null values for known inventory variables."""
        if value is None:
            raise ValueError("Inventory variables must be omitted when unset")
        return value

    @field_validator("ansible_httpapi_port", mode="before")
    @classmethod
    def parse_port(cls, value: object) -> object:
        """Accept decimal port strings used by existing inventories."""
        if isinstance(value, str) and value.strip().isdecimal():
            return int(value)
        return value


class Device(BaseModel):
    model_config = ConfigDict(frozen=True)
    name: str
    endpoint: str
    eligible: bool
    read_allowed: bool
    diagnostics_allowed: bool
    packet_capture_allowed: bool
    variables: InventoryVariables = Field(repr=False, exclude=True)

    def allowed(self, operation: Operation) -> bool:
        """Look up the host's effective permission for an operation."""
        match operation:
            case "read":
                return self.read_allowed
            case "ping":
                return self.diagnostics_allowed
            case "packet_capture":
                return self.packet_capture_allowed

    def view(self, groups: list[str]) -> HostView:
        """Project the host into a client-safe inventory record."""
        return HostView(
            inventory_hostname=self.name,
            resolved_endpoint=self.endpoint,
            eligible=self.eligible,
            read_allowed=self.read_allowed,
            diagnostics_allowed=self.diagnostics_allowed,
            packet_capture_allowed=self.packet_capture_allowed,
            ineligibility_reasons=[]
            if self.eligible
            else ["host is not explicitly marked as EOS eligible"],
            group_memberships=groups,
        )


class EosInventory:
    """Expose EOS source metadata and client views over one Nornir inventory."""

    def __init__(self, native: Inventory, path: Path | None, schema_kind: InventorySchema):
        """Associate the canonical inventory with its source metadata."""
        self.native = native
        self.path = path
        self.schema_kind = schema_kind

    def target(self, name: str) -> tuple[TargetType, list[Host]]:
        """Expand a host, native group, or the MCP all-hosts target."""
        if name in self.native.hosts:
            return "host", [self.native.hosts[name]]
        if name == "all":
            return "group", [self.native.hosts[host] for host in sorted(self.native.hosts)]
        if name not in self.native.groups:
            raise AppError("target_not_found", f"Unknown inventory target {name}")
        return "group", sorted(self.native.children_of_group(name), key=lambda host: host.name)

    def view(self, include_ineligible: bool = False) -> InventoryView:
        """Build a sanitized view of hosts and groups for clients."""
        members: dict[str, list[Host]] = defaultdict(list)
        hosts = []
        for name in sorted(self.native.hosts, key=inventory_order):
            host = self.native.hosts[name]
            memberships = sorted(group.name for group in host.extended_groups())
            for group_name in memberships:
                members[group_name].append(host)
            device = device_policy(host)
            if device.eligible or include_ineligible:
                hosts.append(device.view(memberships))

        children: dict[str, list[str]] = defaultdict(list)
        for group in self.native.groups.values():
            for parent in group.groups:
                children[parent.name].append(group.name)
        children["all"] = list(self.native.groups.keys() - {"all"})
        members["all"] = list(self.native.hosts.values())
        groups = []
        for name in sorted(self.native.groups.keys() | {"all"}, key=inventory_order):
            eligible = sum(device_policy(host).eligible for host in members[name])
            groups.append(
                GroupView(
                    name=name,
                    actionable=eligible > 0,
                    eligible_host_count=eligible,
                    ineligible_host_count=len(members[name]) - eligible,
                    resolved_hosts=sorted(host.name for host in members[name]),
                    children=sorted(children[name]),
                )
            )
        return InventoryView(hosts=hosts, groups=groups)

    def summary(self) -> InventorySummary:
        """Return source information and host and group totals."""
        devices = [device_policy(host) for host in self.native.hosts.values()]
        return InventorySummary(
            path=str(self.path) if self.path is not None else None,
            basename=self.path.name if self.path is not None else None,
            schema_kind=self.schema_kind,
            total_hosts=len(devices),
            total_groups=len(self.native.groups.keys() | {"all"}),
            eos_eligible_hosts=sum(host.eligible for host in devices),
            read_allowed_hosts=sum(host.read_allowed for host in devices),
        )


def device_policy(host: Host) -> Device:
    """Retrieve the validated EOS policy attached to a native host by the loader."""
    return cast(Device, host.data[DEVICE_POLICY])


def mapping(value: object, path: str, code: str) -> Vars:
    """Read a YAML mapping and validate its key types."""
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise AppError(code, f"{path} must be a mapping with string keys", path=path)
    return value


def check_keys(variables: Vars, keys: set[str], path: str, code: str) -> None:
    """Reject unsupported keys in an inventory mapping."""
    unexpected = variables.keys() - keys
    if unexpected:
        raise AppError(
            code, f"Unsupported keys in {path}: {', '.join(sorted(unexpected))}", path=path
        )


def names(value: object, path: str) -> set[str]:
    """Read an inventory list of names as a membership set."""
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise AppError("inventory_list_invalid", f"{path} must be a list of strings", path=path)
    return set(value)


def safe_name(name: str, path: str) -> None:
    """Check the allowed characters for a local inventory name."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise AppError("inventory_name_invalid", f"Invalid inventory name at {path}", path=path)


def parse_inventory(path: Path) -> EosInventory:
    """Load canonical or simplified YAML into native Nornir inventory objects."""
    root = mapping(load_yaml(path, "inventory"), "inventory", "inventory_invalid_root")
    hosts, groups, defaults = Hosts(), Groups(), Defaults()
    if "all" in root:
        canonical = True
        check_keys(root, {"all"}, "inventory", "inventory_structural_key_invalid")
        visiting: set[int] = set()

        def walk(name: str, value: object, *, top: bool = False) -> Vars:
            """Collect a canonical group, its hosts, and its children."""
            safe_name(name, name)
            node = mapping(value, name, "inventory_group_invalid")
            if id(node) in visiting or (name == "all" and not top):
                raise AppError(
                    "inventory_group_cycle", f"Inventory group cycle at {name}", path=name
                )
            visiting.add(id(node))
            check_keys(
                node, {"vars", "hosts", "children"}, name, "inventory_group_structural_key_invalid"
            )
            variables = mapping(node.get("vars", {}), f"{name}.vars", "inventory_vars_invalid")
            members = mapping(node.get("hosts", {}), f"{name}.hosts", "inventory_hosts_invalid")
            children = mapping(
                node.get("children", {}), f"{name}.children", "inventory_children_invalid"
            )
            for host, data in members.items():
                safe_name(host, host)
                supplied = {} if data is None else mapping(data, host, "inventory_host_invalid")
                if host in hosts and supplied:
                    raise AppError(
                        "inventory_host_duplicate_definition",
                        f"Duplicate host definition: {host}",
                        path=host,
                    )
                if host not in hosts:
                    hosts[host] = Host(host, defaults=defaults, data=supplied.copy())
            for child, child_node in children.items():
                walk(child, {} if child_node is None else child_node)
            if not top:
                if name not in groups:
                    groups[name] = Group(name, defaults=defaults)
                group = groups[name]
                group.data.update(variables)
                for host in members:
                    hosts[host].groups.add(group)
                for child in children:
                    groups[child].groups.add(group)
            visiting.remove(id(node))
            return variables

        global_vars = walk("all", root["all"], top=True)
    else:
        canonical = False
        if not root.keys() & {"version", "vars", "hosts", "groups"}:
            raise AppError(
                "inventory_unsupported_schema", "Expected canonical all or simplified inventory"
            )
        check_keys(
            root,
            {"version", "vars", "hosts", "groups"},
            "inventory",
            "inventory_structural_key_invalid",
        )
        if type(root.get("version", 1)) is not int or root.get("version", 1) != 1:
            raise AppError("inventory_version_invalid", "Simplified inventory version must be 1")
        global_vars = mapping(root.get("vars", {}), "vars", "inventory_vars_invalid")
        for host, data in mapping(
            root.get("hosts", {}), "hosts", "inventory_hosts_invalid"
        ).items():
            safe_name(host, host)
            variables = mapping(data, host, "inventory_host_invalid")
            hosts[host] = Host(host, defaults=defaults, data=variables.copy())
        definitions = mapping(root.get("groups", {}), "groups", "inventory_groups_invalid")
        for name in definitions:
            safe_name(name, name)
            if name == "all":
                raise AppError(
                    "inventory_group_reserved", "Simplified inventory may not define groups.all"
                )
            groups[name] = Group(name, defaults=defaults)
        for name, data in definitions.items():
            node = mapping(data, name, "inventory_group_invalid")
            check_keys(
                node, {"hosts", "children", "vars"}, name, "inventory_group_structural_key_invalid"
            )
            group = groups[name]
            group.data = mapping(node.get("vars", {}), f"{name}.vars", "inventory_vars_invalid")
            for host in sorted(names(node.get("hosts", []), f"{name}.hosts")):
                if host not in hosts:
                    raise AppError(
                        "inventory_group_host_missing", f"Unknown host in {name}: {host}"
                    )
                hosts[host].groups.add(group)
            for child in sorted(names(node.get("children", []), f"{name}.children")):
                if child not in groups:
                    raise AppError(
                        "inventory_group_child_missing", f"Unknown child group in {name}: {child}"
                    )
                groups[child].groups.add(group)

    defaults.data = global_vars
    schema = "canonical-ansible-yaml" if canonical else "simplified-yaml"
    inventory = Inventory(hosts=hosts, groups=groups, defaults=defaults)
    return prepare_inventory(inventory, path, schema, local_vars)


def local_vars(element: Defaults | Host) -> Vars:
    """Read the local variables stored on a YAML inventory element."""
    return element.data


def group_depths(inventory: Inventory) -> dict[str, int]:
    """Validate native group links and calculate the maximum depth of each group."""
    groups = inventory.groups
    for element in (*groups.values(), *inventory.hosts.values()):
        if any(groups.get(parent.name) is not parent for parent in element.groups):
            raise AppError(
                "inventory_group_child_missing", "Nornir inventory references a missing group"
            )
    parents = {name: [parent.name for parent in group.groups] for name, group in groups.items()}
    try:
        ordered = tuple(TopologicalSorter(parents).static_order())
    except CycleError as error:
        raise AppError("inventory_group_cycle", "Inventory group graph contains a cycle") from error
    depths: dict[str, int] = {}
    for name in ordered:
        depths[name] = max((depths[parent] for parent in parents[name]), default=0) + 1
    return depths


def prepare_inventory(
    inventory: Inventory,
    path: Path | None,
    schema: InventorySchema,
    variables_for: Callable[[Defaults | Host], Vars],
) -> EosInventory:
    """Validate EOS inheritance and attach effective policy to each native host."""
    if collisions := inventory.hosts.keys() & (inventory.groups.keys() | {"all"}):
        raise AppError(
            "inventory_name_collision", f"Host/group name collision: {sorted(collisions)[0]}"
        )
    depths = group_depths(inventory)
    global_vars = variables_for(inventory.defaults)
    group_vars = {name: variables_for(group) for name, group in inventory.groups.items()}
    host_vars = {name: variables_for(host) for name, host in inventory.hosts.items()}
    for path_label, variables in [
        ("vars", global_vars),
        *((f"hosts.{name}", data) for name, data in host_vars.items()),
        *((f"groups.{name}.vars", data) for name, data in group_vars.items()),
    ]:
        validate_vars(variables, path_label, schema != "simplified-yaml")
    for name in sorted(inventory.hosts, key=inventory_order):
        host = inventory.hosts[name]
        inherited = dict(global_vars)
        values_at_depth: dict[tuple[int, str], object] = {}
        # EOS compatibility requires depth precedence and detects equal-depth conflicts.
        membership = (group.name for group in host.extended_groups())
        for group_name in sorted(membership, key=lambda group: (depths[group], group)):
            depth = depths[group_name]
            for key, value in group_vars[group_name].items():
                previous = values_at_depth.setdefault((depth, key), value)
                if previous != value or type(previous) is not type(value):
                    raise AppError(
                        "inventory_same_level_conflict",
                        f"{name} inherits conflicting values for {key} at group depth {depth}",
                        path=name,
                    )
                inherited[key] = value
        inherited.update(host_vars[name])
        variables = InventoryVariables.model_validate(inherited)
        ansible, mcp = variables.ansible_network_os, variables.mcp_platform
        if (
            ansible is not None
            and mcp is not None
            and ((ansible == "eos") != (mcp == "arista_eos"))
        ):
            raise AppError(
                "inventory_platform_conflict",
                f"{name} has conflicting platform declarations",
                path=name,
            )
        eligible = ansible == "eos" or mcp == "arista_eos"
        read = eligible and variables.mcp_read_allowed
        diagnostics = read and variables.mcp_diagnostics_allowed
        host.data[DEVICE_POLICY] = Device(
            name=name,
            endpoint=variables.ansible_host or name,
            eligible=eligible,
            read_allowed=read,
            diagnostics_allowed=diagnostics,
            packet_capture_allowed=diagnostics and variables.mcp_packet_capture_allowed,
            variables=variables,
        )
    return EosInventory(inventory, path, schema)


def inventory_order(value: str) -> tuple[str, str, str]:
    """Supply a case-insensitive sort key with deterministic tie breaking."""
    return value.lower(), value.swapcase(), value


def validate_vars(variables: Vars, path: str, canonical: bool) -> None:
    """Check known variables at one inventory scope."""
    if not canonical and "mcp_user" in variables:
        label = f"{path}.mcp_user"
        raise AppError(
            "inventory_var_unsupported", f"{label} requires canonical inventory", path=label
        )
    try:
        InventoryVariables.model_validate(variables)
    except ValidationError as error:
        issue = error.errors(include_input=False, include_context=False, include_url=False)[0]
        label = f"{path}.{issue['loc'][0]}"
        raise AppError(
            "inventory_var_type_invalid", f"Invalid value for {label}", path=label
        ) from None


def connection_options(device: Device, config: Config) -> ConnectionOptions:
    """Resolve settings for the host's Nornir eAPI connection."""
    variables, defaults = device.variables, config.default_connection
    username = variables.mcp_user or variables.ansible_user or defaults.ansible_user
    if not username:
        raise AppError(
            "connection_username_missing",
            f"Missing effective username for host {device.name}",
            path=device.name,
        )
    env = variables.mcp_password_env
    password = variables.ansible_password.get_secret_value() if variables.ansible_password else None
    if env and password:
        raise AppError(
            "connection_password_source_invalid",
            f"Expected exactly one password source for host {device.name}",
            path=device.name,
        )
    if not password:
        env = env or defaults.mcp_password_env
        if not env:
            raise AppError(
                "connection_password_source_missing",
                f"Missing password source for host {device.name}",
                path=device.name,
            )
        if not env.startswith(tuple(config.secret_env_prefixes)):
            raise AppError(
                "connection_password_env_prefix_invalid",
                f"Password env var {env} for host {device.name} does not match any allowed prefix",
                path=device.name,
            )
        password = os.environ.get(env)
        if not password:
            raise AppError(
                "connection_password_env_missing",
                f"Password env var {env} for host {device.name} is not set",
                path=device.name,
            )
    verify = next(
        value
        for value in (
            variables.mcp_validate_certs,
            variables.ansible_httpapi_validate_certs,
            defaults.mcp_validate_certs,
            True,
        )
        if value is not None
    )
    options = EapiOptions(
        verify=verify,
        ca_file=config.ca_file,
        version=config.eapi_version,
        timeout_ms=config.read_timeout_ms,
        response_limit=config.max_response_size_bytes,
    )
    return ConnectionOptions(
        hostname=device.endpoint,
        username=username,
        password=password,
        platform="eos",
        port=variables.ansible_httpapi_port or defaults.ansible_httpapi_port or 443,
        extras=options.model_dump(),
    )
