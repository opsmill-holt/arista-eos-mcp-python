# NetBox, Infrahub, and Nautobot inventory sources

Install the extra for the source you use. Use `--all-extras` to install all three together.

```sh
uv sync --extra netbox
uv sync --extra infrahub
uv sync --extra nautobot
```

Set `inventory` in the EOS MCP server YAML to a plugin configuration. Pass that file to the existing CLI commands.

```sh
uv run --extra netbox eos-mcp-server validate-inventory --config server.yml --json
uv run --extra netbox eos-mcp-server serve --config server.yml
```

Use `--extra infrahub` for Infrahub or `--extra nautobot` for Nautobot. When launching the executable directly from an MCP client, install the extra in its Python environment first and supply the source and device credentials through the client's environment. An explicit `--inventory /path/to/inventory.yml` takes precedence over the configured source.

## NetBox

The server uses the `NetBoxInventory2` Nornir plugin. The following example loads active devices. The API token comes from `NB_TOKEN` by default. Both legacy tokens and `nbt_`-prefixed v2 tokens are supported.

```yaml
inventory:
  plugin: NetBoxInventory2
  options:
    nb_url: https://netbox.example.net
    filter_parameters:
      status: active

defaultConnection:
  ansibleUser: eos-mcp
  mcpPasswordEnv: EOS_MCP_PASSWORD
```

The plugin takes the primary IP from NetBox and generates groups such as `site__lab` and `platform__arista-eos`. EOS MCP uses platform slugs by default. Set `use_platform_slug: false` to use platform names or `use_platform_napalm_driver: true` to use the NAPALM driver. NetBox custom fields with EOS inventory keys such as `mcp_read_allowed` and `mcp_packet_capture_allowed` are carried through. A null device custom field is treated as unset. [NetBox plugin reference](https://nornir-netbox.readthedocs.io/en/latest/usage/) · [NetBox token formats](https://netbox.readthedocs.io/en/stable/integrations/rest-api/)

## Infrahub

The server uses the `InfrahubInventory` Nornir plugin. Adjust `host_node.kind` and the mappings to match your Infrahub schema. Set `INFRAHUB_API_TOKEN` in the server process environment.

```yaml
inventory:
  plugin: InfrahubInventory
  options:
    address: https://infrahub.example.net
    branch: main
    host_node:
      kind: InfraDevice
    schema_mappings:
      - name: hostname
        mapping: primary_address.address
      - name: platform
        mapping: platform.nornir_platform
    group_mappings:
      - site.name

defaultConnection:
  ansibleUser: eos-mcp
  mcpPasswordEnv: EOS_MCP_PASSWORD
```

The plugin loads standard group memberships and groups from `group_mappings`. A `schema_mappings` entry can also map an EOS inventory variable, such as `mcp_diagnostics_allowed`, from an attribute on the device. Explicitly mapped connection and policy fields must resolve for every returned device. Use `host_node.filters` to scope the query to devices where those mappings apply. [Infrahub plugin reference](https://docs.infrahub.app/nornir/references/plugins/infrahub_inventory)

## Nautobot

The server uses the `NautobotInventory` Nornir plugin to fetch devices from the Nautobot REST API. Set `NAUTOBOT_TOKEN` in the server process environment. You can also set `NAUTOBOT_URL` and omit `nautobot_url` from the configuration. Use the instance URL without the `/api` suffix.

```yaml
inventory:
  plugin: NautobotInventory
  options:
    nautobot_url: https://nautobot.example.net
    filter_parameters:
      status: Active

defaultConnection:
  ansibleUser: eos-mcp
  mcpPasswordEnv: EOS_MCP_PASSWORD
```

The plugin picks the primary IPv4 address, then the primary IPv6 address, then the device name. Set the device platform's network driver to `arista_eos` or `eos` for EOS eligibility. Nautobot device custom fields can provide EOS inventory settings such as `mcp_read_allowed`, `mcp_diagnostics_allowed`, or `ansible_httpapi_port`. A null custom field is treated as unset.

The plugin produces a flat host list. Target a device by name or use `all` for the devices loaded by the configured filters. Group policy still applies to `all`, so scope the API filters to eligible devices if you intend to run group operations. [Nautobot plugin reference](https://docs.nautobot.com/projects/nornir-nautobot/en/latest/user/inventory/)

## Shared behavior

- Set `inventory.tokenEnv` to select a different source-token variable. Source API tokens and EOS device passwords are separate credentials. Prefer environment variables for both.
- NetBox and Infrahub resolve `defaults_file` and `group_file` relative to the server config. The implicit defaults are `defaults.yaml` and `groups.yaml` for NetBox or `group.yaml` for Infrahub. A NetBox `ssl_verify` CA bundle path follows the same rule.
- The server maps Nornir's `hostname`, `platform`, `username`, `password`, and `port` to EOS inventory fields. In these sources, `port` is the HTTPS eAPI port. The default is 443. Explicit EOS inventory fields in host or group data take precedence over native attributes at the same scope. The server recognizes EOS platform values such as `eos`, `arista-eos`, and `Arista EOS`.
- Group access checks apply to every resolved device. A mixed group containing an ineligible or denied host fails before any device receives an eAPI request. Use `eos_list_inventory` and `eos_preview_target` to inspect the loaded inventory and permissions.
- The server loads the remote inventory once per invocation. Restart a running stdio server to pick up source changes. Inventory validation and server info fetch the source snapshot. Run `probe` to test device connectivity.

Run the plugin integration tests with all extras installed.

```sh
uv run --all-extras pytest
```
