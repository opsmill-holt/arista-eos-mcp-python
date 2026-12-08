# Two-switch cEOS validation lab

Containerlab uses the cached `registry.opsmill.io/external/ceos-image:4.29.0.2F` image. The topology sets the image pull policy to `Never`. Both nodes run HTTPS eAPI on their management interfaces and share a routed Ethernet1 link.

| Node | HTTPS eAPI | Ethernet1 |
| --- | --- | --- |
| `eos1` | `172.30.29.11:443` | `192.0.2.1/30` |
| `eos2` | `172.30.29.12:443` | `192.0.2.2/30` |

Run these commands from the repository root on the Docker host with Containerlab and uv installed.

```sh
containerlab deploy -t labs/two-node/topology.clab.yml
containerlab inspect -t labs/two-node/topology.clab.yml
export EOS_MCP_LAB_PASSWORD=admin
```

The lab uses disposable `admin` credentials and self-signed HTTPS certificates. The inventory disables certificate verification for these nodes. Docker publishes no host ports. Run the server on the Docker host so it can reach the lab's management bridge.

Run the live checks over MCP stdio. The script appends `serve --inventory` and the lab inventory to the server command you supply. With a checkout of the [pinned TypeScript reference](https://github.com/aristanetworks/eos-mcp-server/tree/a86ba4568d171a16df7798e2ca3e5c8fdfddfa75) built via `npm ci` and `npm run build` on Node 24, run the following command.

```sh
uv run --python 3.14 labs/two-node/smoke.py -- node /path/to/eos-mcp-server/dist/index.js
```

For the Python port, run this command from the repository root after `uv sync --python 3.14`.

```sh
uv run --python 3.14 labs/two-node/smoke.py -- "$PWD/.venv/bin/eos-mcp-server"
```

The smoke check covers all nine upstream tools, including group reads, Event Monitor, ping across the link in both directions, a capture with no matching packets, and a capture filled by ICMP from the peer.

Remove the lab when you finish testing.

```sh
containerlab destroy -t labs/two-node/topology.clab.yml --cleanup
```
