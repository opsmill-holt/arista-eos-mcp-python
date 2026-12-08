"""Normalize upstream inventory formats and resolve EOS inventory policy."""

import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import Any, Literal

from nornir.core.inventory import ConnectionOptions, Host
from nornir_eos_eapi import CONNECTION_NAME

from .config import AppError, Config, load_yaml

Vars = dict[str, Any]
Operation = Literal["read", "ping", "packet_capture"]
BOOLEAN_VARS = {
    "mcp_read_allowed",
    "mcp_diagnostics_allowed",
    "mcp_packet_capture_allowed",
    "mcp_validate_certs",
    "ansible_httpapi_validate_certs",
}
STRING_VARS = {
    "ansible_host",
    "ansible_user",
    "mcp_user",
    "ansible_network_os",
    "mcp_platform",
    "mcp_password_env",
    "ansible_password",
}


@dataclass
class Group:
    variables: Vars = field(default_factory=dict)
    hosts: set[str] = field(default_factory=set)
    children: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class Device:
    name: str
    endpoint: str
    eligible: bool
    read_allowed: bool
    diagnostics_allowed: bool
    packet_capture_allowed: bool
    groups: tuple[str, ...]
    variables: Vars = field(repr=False)

    def allowed(self, operation: Operation) -> bool:
        return {
            "read": self.read_allowed,
            "ping": self.diagnostics_allowed,
            "packet_capture": self.packet_capture_allowed,
        }[operation]

    def view(self) -> dict[str, Any]:
        return {
            "inventory_hostname": self.name,
            "resolved_endpoint": self.endpoint,
            "eligible": self.eligible,
            "read_allowed": self.read_allowed,
            "diagnostics_allowed": self.diagnostics_allowed,
            "packet_capture_allowed": self.packet_capture_allowed,
            "ineligibility_reasons": []
            if self.eligible
            else ["host is not explicitly marked as EOS eligible"],
            "group_memberships": list(self.groups),
        }


@dataclass(frozen=True)
class Inventory:
    path: Path | None
    schema: str
    devices: dict[str, Device]
    groups: dict[str, Group]

    def target(self, name: str) -> tuple[str, list[Device]]:
        if name in self.devices:
            return "host", [self.devices[name]]
        if name not in self.groups:
            raise AppError("target_not_found", f"Unknown inventory target {name}")
        return "group", [self.devices[host] for host in sorted(self.groups[name].hosts)]

    def view(self, include_ineligible: bool = False) -> dict[str, Any]:
        groups = []
        for name, group in self.groups.items():
            eligible = sum(self.devices[host].eligible for host in group.hosts)
            groups.append(
                {
                    "name": name,
                    "actionable": eligible > 0,
                    "eligible_host_count": eligible,
                    "ineligible_host_count": len(group.hosts) - eligible,
                    "resolved_hosts": sorted(group.hosts),
                    "children": sorted(group.children),
                }
            )
        return {
            "hosts": [
                device.view()
                for device in self.devices.values()
                if device.eligible or include_ineligible
            ],
            "groups": groups,
        }

    def summary(self) -> dict[str, Any]:
        return {
            "path": str(self.path) if self.path is not None else None,
            "basename": self.path.name if self.path is not None else None,
            "schemaKind": self.schema,
            "totalHostCount": len(self.devices),
            "totalGroupCount": len(self.groups),
            "eosEligibleHostCount": sum(host.eligible for host in self.devices.values()),
            "readAllowedHostCount": sum(host.read_allowed for host in self.devices.values()),
        }


def mapping(value: object, path: str, code: str) -> Vars:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise AppError(code, f"{path} must be a mapping with string keys", path=path)
    return value


def check_keys(variables: Vars, keys: set[str], path: str, code: str) -> None:
    unexpected = variables.keys() - keys
    if unexpected:
        raise AppError(
            code, f"Unsupported keys in {path}: {', '.join(sorted(unexpected))}", path=path
        )


def names(value: object, path: str) -> set[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise AppError("inventory_list_invalid", f"{path} must be a list of strings", path=path)
    return set(value)


def safe_name(name: str, path: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise AppError("inventory_name_invalid", f"Invalid inventory name at {path}", path=path)


def parse_inventory(path: Path) -> Inventory:
    root = mapping(load_yaml(path, "inventory"), "inventory", "inventory_invalid_root")
    hosts: dict[str, Vars] = {}
    groups: dict[str, Group] = {}
    if "all" in root:
        canonical = True
        check_keys(root, {"all"}, "inventory", "inventory_structural_key_invalid")
        visiting: set[int] = set()

        def walk(name: str, value: object, *, top: bool = False) -> Vars:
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
                hosts.setdefault(host, supplied)
            for child, child_node in children.items():
                walk(child, {} if child_node is None else child_node)
            if not top:
                group = groups.setdefault(name, Group())
                group.variables.update(variables)
                group.hosts.update(members)
                group.children.update(children)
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
            hosts[host] = mapping(data, host, "inventory_host_invalid")
        for name, data in mapping(
            root.get("groups", {}), "groups", "inventory_groups_invalid"
        ).items():
            safe_name(name, name)
            if name == "all":
                raise AppError(
                    "inventory_group_reserved", "Simplified inventory may not define groups.all"
                )
            node = mapping(data, name, "inventory_group_invalid")
            check_keys(
                node, {"hosts", "children", "vars"}, name, "inventory_group_structural_key_invalid"
            )
            groups[name] = Group(
                mapping(node.get("vars", {}), f"{name}.vars", "inventory_vars_invalid"),
                names(node.get("hosts", []), f"{name}.hosts"),
                names(node.get("children", []), f"{name}.children"),
            )

    schema = "canonical-ansible-yaml" if canonical else "simplified-yaml"
    return build_inventory(path, schema, global_vars, hosts, groups)


def build_inventory(
    path: Path | None,
    schema: str,
    global_vars: Vars,
    hosts: dict[str, Vars],
    groups: dict[str, Group],
) -> Inventory:
    if collisions := hosts.keys() & (groups.keys() | {"all"}):
        raise AppError(
            "inventory_name_collision", f"Host/group name collision: {sorted(collisions)[0]}"
        )
    for path_label, variables in [
        ("vars", global_vars),
        *((f"hosts.{name}", data) for name, data in hosts.items()),
        *((f"groups.{name}.vars", group.variables) for name, group in groups.items()),
    ]:
        validate_vars(variables, path_label, schema != "simplified-yaml")
    parents: dict[str, set[str]] = {name: set() for name in groups}
    for name, group in groups.items():
        if unknown := group.hosts - hosts.keys():
            raise AppError(
                "inventory_group_host_missing", f"Unknown host in {name}: {sorted(unknown)[0]}"
            )
        for child in group.children:
            if child not in groups:
                raise AppError(
                    "inventory_group_child_missing", f"Unknown child group in {name}: {child}"
                )
            parents[child].add(name)
    try:
        ordered = tuple(TopologicalSorter(parents).static_order())
    except CycleError as error:
        raise AppError("inventory_group_cycle", "Inventory group graph contains a cycle") from error
    depths: dict[str, int] = {}
    for name in ordered:
        depths[name] = max((depths[parent] for parent in parents[name]), default=0) + 1
    for name in reversed(ordered):
        for parent in parents[name]:
            groups[parent].hosts.update(groups[name].hosts)
    membership: dict[str, list[str]] = defaultdict(list)
    for name in sorted(groups):
        for host in groups[name].hosts:
            membership[host].append(name)
    devices = {}
    for host in sorted(hosts, key=inventory_order):
        inherited = dict(global_vars)
        values_at_depth: dict[tuple[int, str], object] = {}
        for group_name in sorted(membership[host], key=depths.__getitem__):
            depth = depths[group_name]
            for key, value in groups[group_name].variables.items():
                previous = values_at_depth.setdefault((depth, key), value)
                if previous != value or type(previous) is not type(value):
                    raise AppError(
                        "inventory_same_level_conflict",
                        f"{host} inherits conflicting values for {key} at group depth {depth}",
                        path=host,
                    )
                inherited[key] = value
        inherited.update(hosts[host])
        ansible, mcp = inherited.get("ansible_network_os"), inherited.get("mcp_platform")
        if (
            ansible is not None
            and mcp is not None
            and ((ansible == "eos") != (mcp == "arista_eos"))
        ):
            raise AppError(
                "inventory_platform_conflict",
                f"{host} has conflicting platform declarations",
                path=host,
            )
        eligible = ansible == "eos" or mcp == "arista_eos"
        read = eligible and inherited.get("mcp_read_allowed", True)
        diagnostics = read and inherited.get("mcp_diagnostics_allowed", True)
        devices[host] = Device(
            host,
            inherited.get("ansible_host", host),
            eligible,
            read,
            diagnostics,
            diagnostics and inherited.get("mcp_packet_capture_allowed", True),
            tuple(membership[host]),
            inherited,
        )
    groups["all"] = Group(hosts=set(hosts), children=set(groups) - {"all"})
    return Inventory(
        path,
        schema,
        devices,
        dict(sorted(groups.items(), key=lambda item: inventory_order(item[0]))),
    )


def inventory_order(value: str) -> tuple[str, str, str]:
    return value.lower(), value.swapcase(), value


def validate_vars(variables: Vars, path: str, canonical: bool) -> None:
    for key, value in variables.items():
        label = f"{path}.{key}"
        if key == "mcp_user" and not canonical:
            raise AppError(
                "inventory_var_unsupported", f"{label} requires canonical inventory", path=label
            )
        invalid = (
            (key in BOOLEAN_VARS and type(value) is not bool)
            or (key in STRING_VARS and (not isinstance(value, str) or not value))
            or (
                key == "ansible_httpapi_port"
                and (
                    type(value) not in {str, int}
                    or not str(value).strip().isdecimal()
                    or not 1 <= int(value) <= 65535
                )
            )
        )
        if invalid:
            raise AppError("inventory_var_type_invalid", f"Invalid value for {label}", path=label)


def connection_host(device: Device, config: Config) -> Host:
    variables, defaults = device.variables, config.default_connection
    username = variables.get("mcp_user", variables.get("ansible_user", defaults.ansible_user))
    if not username:
        raise AppError(
            "connection_username_missing",
            f"Missing effective username for host {device.name}",
            path=device.name,
        )
    env, password = variables.get("mcp_password_env"), variables.get("ansible_password")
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
    default_verify = (
        defaults.mcp_validate_certs if defaults.mcp_validate_certs is not None else True
    )
    verify = variables.get(
        "mcp_validate_certs", variables.get("ansible_httpapi_validate_certs", default_verify)
    )
    return Host(
        device.name,
        hostname=device.endpoint,
        username=username,
        password=password,
        platform="eos",
        port=int(variables.get("ansible_httpapi_port", defaults.ansible_httpapi_port or 443)),
        connection_options={
            CONNECTION_NAME: ConnectionOptions(
                extras={
                    "verify": verify,
                    "ca_file": config.ca_file,
                    "version": config.eapi_version,
                    "timeout_ms": config.read_timeout_ms,
                    "response_limit": config.max_response_size_bytes,
                }
            )
        },
    )
