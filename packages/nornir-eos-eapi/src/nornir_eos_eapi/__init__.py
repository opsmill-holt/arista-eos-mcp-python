"""Reusable async Nornir connection for EOS JSON-RPC."""

import asyncio
import json
import ssl
from typing import Any, Literal
from uuid import uuid4

import httpx
from nornir.core.configuration import Config
from nornir.core.plugins.connections import ConnectionCapability
from pydantic import BaseModel, ConfigDict, Field, SerializerFunctionWrapHandler, model_serializer

CONNECTION_NAME = "eos_eapi"


type OutputFormat = Literal["json", "text"]
type OutputMode = Literal["auto", "json", "text"]


class EapiOptions(BaseModel):
    """Connection options accepted through Nornir extras."""

    model_config = ConfigDict(hide_input_in_errors=True, strict=True)
    version: Literal["latest", 1] = "latest"
    response_limit: int = Field(default=1_048_576, gt=0)
    timeout_ms: int = Field(default=10_000, gt=0)
    verify: bool = True
    ca_file: str | None = None


class RunCommands(BaseModel):
    version: Literal["latest", 1]
    cmds: list[str]
    format: OutputFormat
    request_timeout: float | None = Field(default=None, serialization_alias="requestTimeout")


class RpcRequest(BaseModel):
    jsonrpc: Literal["2.0"] = "2.0"
    method: Literal["runCmds"] = "runCmds"
    params: RunCommands
    id: str


class CommandResult(BaseModel):
    """An EOS command and its normalized JSON or text output."""

    command: str
    output_format: OutputFormat
    output: Any
    raw_entry: Any = None
    privileged: Literal[True] | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_serializer(mode="wrap")
    def _serialize(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """Omit the raw entry when it was not requested, preserving explicit nulls."""
        data = handler(self)
        if "raw_entry" not in self.model_fields_set:
            data.pop("raw_entry", None)
        return data


class EapiError(Exception):
    def __init__(self, code: str, message: str, *, rpc_code: int | None = None, data: Any = None):
        """Keep the normalized error and any native JSON-RPC evidence."""
        super().__init__(message)
        self.code = code
        self.rpc_code = rpc_code
        self.data = data

    @property
    def device_time_limit(self) -> bool:
        """Identify replies confirming the device stopped the command."""
        return (
            self.rpc_code == 1001
            and isinstance(self.data, list)
            and len(self.data) == 2
            and isinstance(self.data[0], dict)
            and "errors" not in self.data[0]
            and isinstance(self.data[1], dict)
            and isinstance(self.data[1].get("errors"), list)
            and "Command exceeded its allowed time limit" in self.data[1]["errors"]
        )


class EapiConnection:
    """One reusable HTTPS session per Nornir host."""

    client: httpx.AsyncClient | None = None

    def get_capabilities(self) -> frozenset[ConnectionCapability]:
        """Advertise the native asyncio connection mode to Nornir."""
        return frozenset({"asyncio"})

    async def aopen(
        self,
        hostname: str | None,
        username: str | None,
        password: str | None,
        port: int | None,
        platform: str | None,
        extras: dict[str, Any] | None = None,
        configuration: Config | None = None,
    ) -> None:
        """Initialize an HTTPS client for the selected EOS host."""
        if not hostname or not username or not password:
            raise EapiError("connection_invalid", "EOS connection requires a host and credentials")
        try:
            self.options = EapiOptions.model_validate(extras or {})
            context = await asyncio.to_thread(
                _tls_context, self.options.verify, self.options.ca_file
            )
            self.endpoint = httpx.URL(
                scheme="https", host=hostname.strip("[]"), port=port or 443, path="/command-api"
            )
            self.client = httpx.AsyncClient(
                auth=(username, password),
                verify=context,
                trust_env=False,
                limits=httpx.Limits(
                    max_connections=100, max_keepalive_connections=20, keepalive_expiry=60.0
                ),
            )
        except (ValueError, OSError, httpx.InvalidURL) as error:
            raise EapiError("connection_invalid", "Invalid EOS endpoint or CA bundle") from error
        self.connection = self

    async def aclose(self) -> None:
        """Close the host's HTTP session if it is open."""
        if self.client is not None:
            await self.client.aclose()
            self.client = None

    async def run(
        self,
        commands: list[str],
        mode: OutputMode = "json",
        *,
        enable: bool = False,
        include_raw: bool = False,
        timeout_ms: int | None = None,
        request_timeout: float | None = None,
        request_id: str | None = None,
    ) -> list[CommandResult]:
        """Run a command batch and return normalized per-command results."""
        if not commands:
            raise EapiError("eapi_commands_missing", "Expected at least one EOS command")
        if mode not in {"auto", "json", "text"}:
            raise ValueError(f"Unknown eAPI output mode: {mode}")
        wire_commands = ["enable", *commands] if enable else commands
        output_format = "json" if mode == "auto" else mode
        try:
            entries = await self._request(
                wire_commands, output_format, timeout_ms, request_timeout, request_id
            )
        except EapiError as error:
            if mode != "auto" or error.code != "json_output_unavailable":
                raise
            output_format = "text"
            entries = await self._request(
                wire_commands, output_format, timeout_ms, request_timeout, request_id
            )
        results = []
        for command, entry in zip(commands, entries[int(enable) :], strict=True):
            output = (
                entry.get("output")
                if output_format == "text" and isinstance(entry, dict)
                else entry
            )
            if output_format == "text" and not isinstance(output, str):
                raise EapiError("eapi_text_output_invalid", f"Unexpected text output for {command}")
            result = CommandResult(command=command, output_format=output_format, output=output)
            if include_raw:
                result.raw_entry = entry
            results.append(result)
        return results

    async def _request(
        self,
        commands: list[str],
        output_format: OutputFormat,
        timeout_ms: int | None,
        request_timeout: float | None,
        request_id: str | None,
    ) -> list[Any]:
        """Send an eAPI request and validate the correlated reply."""
        client = self.client
        if client is None:
            raise EapiError("connection_invalid", "EOS connection is closed")
        request_id = request_id or str(uuid4())
        body = RpcRequest(
            params=RunCommands(
                version=self.options.version,
                cmds=commands,
                format=output_format,
                request_timeout=request_timeout,
            ),
            id=request_id,
        )
        deadline = timeout_ms or self.options.timeout_ms
        raw = bytearray()
        try:
            async with (
                asyncio.timeout(deadline / 1000),
                client.stream(
                    "POST",
                    self.endpoint,
                    json=body.model_dump(mode="json", by_alias=True, exclude_none=True),
                    timeout=None,
                    headers={"Accept-Encoding": "identity"},
                ) as response,
            ):
                if not response.is_success:
                    raise EapiError(
                        "eapi_http_error", f"EOS eAPI returned HTTP {response.status_code}"
                    )
                async for chunk in response.aiter_bytes():
                    if len(raw) + len(chunk) > self.options.response_limit:
                        raise EapiError(
                            "response_size_exceeded", "EOS response exceeds maxResponseSizeBytes"
                        )
                    raw.extend(chunk)
        except TimeoutError as error:
            raise EapiError(
                "eapi_request_timeout", f"EOS eAPI request exceeded {deadline} ms"
            ) from error
        except httpx.HTTPError as error:
            raise EapiError("eapi_transport_error", f"EOS eAPI transport error: {error}") from error
        try:
            payload = json.loads(raw)
        except ValueError as error:
            raise EapiError(
                "eapi_response_invalid_json", "EOS response was not valid JSON"
            ) from error
        if (
            not isinstance(payload, dict)
            or payload.get("jsonrpc") != "2.0"
            or payload.get("id") != request_id
        ):
            raise EapiError(
                "eapi_response_uncorrelated", "EOS response did not match the JSON-RPC request"
            )
        if ("result" in payload) == ("error" in payload):
            raise EapiError(
                "eapi_payload_invalid", "EOS response requires exactly one result or error"
            )
        if "error" in payload:
            raise _rpc_error(payload["error"])
        entries = payload["result"]
        if not isinstance(entries, list) or len(entries) != len(commands):
            raise EapiError(
                "eapi_payload_invalid", "EOS result count did not match the command count"
            )
        return entries


def _tls_context(verify: bool, ca_file: str | None) -> ssl.SSLContext:
    """Build the TLS context with the configured trust settings."""
    context = ssl.create_default_context(cafile=ca_file if verify else None)
    # Older cEOS can offer only AES256-SHA. Keep TLS 1.2 and OpenSSL's security level.
    default_ciphers = [
        cipher["name"] for cipher in context.get_ciphers() if cipher["protocol"] != "TLSv1.3"
    ]
    context.set_ciphers(":".join([*default_ciphers, "AES256-SHA"]))
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _rpc_error(value: Any) -> EapiError:
    """Classify an EOS JSON-RPC error and retain native evidence."""
    if not isinstance(value, dict):
        return EapiError("eapi_payload_invalid", "Invalid EOS JSON-RPC error")
    rpc_code, data = value.get("code"), value.get("data")
    message = str(value.get("message", "Unknown error"))
    code = "eapi_json_rpc_error"
    entries = data if isinstance(data, list) else []
    top_text = " ".join([message, *(item for item in entries if isinstance(item, str))]).lower()
    if "json" in top_text or (rpc_code == 1003 and "unconverted command" in message.lower()):
        code = "json_output_unavailable"
    elif rpc_code == 1000 and any(
        "event-monitor not running" in str(item.get("errors", [])).lower()
        for item in entries
        if isinstance(item, dict)
    ):
        code = "event_monitor_not_running"
        message = f"An operator must start EOS Event Monitor. {message}"
    return EapiError(
        code, f"EOS eAPI JSON-RPC error {rpc_code}: {message}", rpc_code=rpc_code, data=data
    )
