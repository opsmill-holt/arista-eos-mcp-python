# Arista EOS MCP for Python

Query Arista EOS switches over HTTPS eAPI from an MCP client. The Python server supports the nine tools and four CLI commands in the Arista TypeScript reference, plus `eos_preview_target` for checking target expansion and inventory permissions before contacting switches.

The server uses FastMCP 4.2.7a3 and Nornir 3.7.0b1. The async eAPI connection plugin builds as a separate Python package under `packages/nornir-eos-eapi/`.

## Run from this checkout

Install Python 3.14 and uv, then sync the workspace and validate your inventory.

```sh
uv sync --python 3.14
uv run eos-mcp-server validate-inventory --inventory /path/to/inventory.yml
uv run eos-mcp-server probe --inventory /path/to/inventory.yml --target leafs
```

The server accepts the upstream canonical Ansible and simplified YAML formats. This canonical inventory defines two switches.

```yaml
all:
  vars:
    ansible_network_os: eos
    ansible_user: eos-mcp
    mcp_password_env: EOS_MCP_PASSWORD
  children:
    leafs:
      hosts:
        leaf1:
          ansible_host: leaf1.example.net
        leaf2:
          ansible_host: leaf2.example.net
```

Set `EOS_MCP_PASSWORD` in the server process environment. HTTPS certificate verification is enabled by default. For a private trust root, set `caFile` in the server YAML. The server resolves paths in that file relative to the file's location. An explicit `--inventory` path overrides the file's `inventory` setting.

Use the optional Nornir plugins to load inventory from [NetBox, Infrahub, or Nautobot](docs/inventory-sources.md).

## Run locally with `uvx`

Use uv 0.12.1 or newer. Run `command -v uvx` to find the executable and use absolute paths for the checkout, inventory, and credentials file. Create a private file outside the checkout, such as `/path/to/eos-mcp.env`, with the variable named by your inventory's `mcp_password_env`.

```dotenv
EOS_MCP_PASSWORD='replace-with-your-eAPI-password'
```

`--from` points to the checkout. uvx resolves the eAPI plugin from the same workspace. Test connectivity with `probe`, then launch the server. [uv tool guide](https://docs.astral.sh/uv/guides/tools/)

```sh
uvx --python 3.14 --env-file /path/to/eos-mcp.env \
  --from /path/to/arista-eos-mcp \
  eos-mcp-server probe --inventory /path/to/inventory.yml --target leafs

uvx --python 3.14 --env-file /path/to/eos-mcp.env \
  --from /path/to/arista-eos-mcp \
  eos-mcp-server --inventory /path/to/inventory.yml
```

Serving over stdio is the default. The process waits for an MCP client on stdin. For a server YAML file, replace `--inventory /path/to/inventory.yml` with `--config /path/to/server.yml`. For a remote inventory, quote the checkout path with the source extra in the `--from` argument, for example `"/path/to/arista-eos-mcp[nautobot]"`, and add the source token to the credentials file. [Remote inventory configuration](docs/inventory-sources.md)

To run a committed version without a local checkout, set `--from` to `"git+https://github.com/opsmill-holt/arista-eos-mcp.git@COMMIT_SHA"` and replace `COMMIT_SHA` with the commit you want. uvx uses your Git credentials if the repository requires authentication.

## Configure Claude Desktop over stdio

In Claude Desktop, open **Settings → Developer → Edit Config**. Add the `eos` entry under `mcpServers` in `claude_desktop_config.json` and keep any existing entries. Replace `/path/to/uvx` with the actual executable path and update the remaining paths for your machine. Save the file and fully restart Claude Desktop. [Claude Desktop local MCP setup](https://modelcontextprotocol.io/docs/develop/connect-local-servers)

```json
{
  "mcpServers": {
    "eos": {
      "command": "/path/to/uvx",
      "args": [
        "--python", "3.14",
        "--env-file", "/path/to/eos-mcp.env",
        "--from", "/path/to/arista-eos-mcp",
        "eos-mcp-server",
        "--inventory", "/path/to/inventory.yml"
      ]
    }
  }
}
```

## Configure Claude Code over stdio

Run this in the project where you want to use the server. With `--scope local`, Claude Code saves the entry for your user in that project. Check the connection with `claude mcp list` or `/mcp` inside Claude Code. [Claude Code MCP setup](https://code.claude.com/docs/en/mcp)

```sh
claude mcp add --scope local --transport stdio eos -- /path/to/uvx \
  --python 3.14 --env-file /path/to/eos-mcp.env \
  --from /path/to/arista-eos-mcp \
  eos-mcp-server --inventory /path/to/inventory.yml

claude mcp list
```

Use `eos_get_server_info` and `eos_list_inventory` to discover available targets. Preview a group for a read, ping, or packet capture using `eos_preview_target`. Its response reports the ordered hosts, policy decision, and target limit. Probe the group to check live connectivity and authentication.

The [upstream tool and inventory reference](https://github.com/aristanetworks/eos-mcp-server/tree/a86ba4568d171a16df7798e2ca3e5c8fdfddfa75) lists the shared inputs and troubleshooting workflows.

## Validate and build

```sh
uv sync --locked --all-packages --all-extras
uv run --no-sync ruff check .
uv run --no-sync ruff format --check .
uv run --no-sync ty check
uv run --no-sync pytest
uv build --all-packages
```

GitHub Actions runs the Ruff and ty checks on pushes and pull requests.

Install the two wheels together in a fresh environment. The plugin also installs on its own for use with Nornir's capability-aware connection registry under the name `eos_eapi`. In Python, its `run()` method returns Pydantic `CommandResult` objects. Read `result.output` for the normalized output or call `result.model_dump()` to get a dictionary.

Use the [two-switch cEOS lab](labs/two-node/README.md) to verify the installed executable over MCP stdio. The [implementation plan](docs/implementation-plan.md) records the compatibility baseline, design and validation milestones.
