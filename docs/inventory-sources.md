# NetBox and Infrahub inventory sources

Install the extra for the source you use. Both extras can be installed together.

```sh
uv sync --extra netbox
uv sync --extra infrahub
```

Set `inventory` in the EOS MCP server YAML to a plugin configuration. Pass that file to the existing CLI commands.

```sh
uv run --extra netbox eos-mcp-server validate-inventory --config server.yml --json
uv run --extra netbox eos-mcp-server serve --config server.yml
```

Use `--extra infrahub` for Infrahub. When launching the executable directly from an MCP client, install the extra in its Python environment first and supply the source and device credentials through the client's environment. An explicit `--inventory /path/to/inventory.yml` takes precedence over the configured source.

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

## Shared behavior

- Set `inventory.tokenEnv` to select a different source-token variable. Source API tokens and EOS device passwords are separate credentials. Prefer environment variables for both.
- Plugin `defaults_file` and `group_file` paths are relative to the server config. The implicit defaults are `defaults.yaml` and `groups.yaml` for NetBox or `group.yaml` for Infrahub. A NetBox `ssl_verify` CA bundle path follows the same rule.
- The server maps Nornir's `hostname`, `platform`, `username`, `password`, and `port` to EOS inventory fields. In these sources, `port` is the HTTPS eAPI port. The default is 443. Explicit EOS inventory fields in host or group data take precedence over native attributes at the same scope. The server recognizes EOS platform values such as `eos`, `arista-eos`, and `Arista EOS`.
- Group access checks apply to every resolved device. A mixed group containing an ineligible or denied host fails before any device receives an eAPI request. Use `eos_list_inventory` and `eos_preview_target` to inspect the loaded inventory and permissions.
- The server loads the remote inventory once per invocation. Restart a running stdio server to pick up source changes. Inventory validation and server info fetch the source snapshot. Run `probe` to test device connectivity.

Run the plugin integration tests with both extras installed.

```sh
uv run --extra netbox --extra infrahub pytest
```
