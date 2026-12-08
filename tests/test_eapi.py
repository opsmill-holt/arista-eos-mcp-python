import asyncio
import json
from typing import Any

import httpx
import pytest
from nornir_eos_eapi import EapiConnection, EapiError


def test_eapi_correlates_responses_and_falls_back_to_text() -> None:
    calls = []

    async def mock(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert request.url == "https://eos.test/command-api"
        assert request.headers["authorization"].startswith("Basic ")
        calls.append(body["params"])
        response: dict[str, Any] = {"jsonrpc": "2.0", "id": body["id"]}
        if len(calls) == 1:
            response["error"] = {"code": 1003, "message": "unconverted command"}
        elif len(calls) == 2:
            response["result"] = [{"output": ""}, {"output": "text result"}]
        else:
            response.update(id="wrong", result=[])
        return httpx.Response(200, json=response)

    async def run() -> None:
        connection = EapiConnection()
        await connection.aopen("eos.test", "lab", "lab", None, "eos")
        await connection.aclose()
        connection.client = httpx.AsyncClient(
            transport=httpx.MockTransport(mock), auth=("lab", "lab")
        )
        try:
            (result,) = await connection.run(
                ["show version"], "auto", enable=True, include_raw=True
            )
            assert result == {
                "command": "show version",
                "output_format": "text",
                "output": "text result",
                "raw_entry": {"output": "text result"},
            }
            assert [call["format"] for call in calls] == ["json", "text"]
            assert all(call["cmds"] == ["enable", "show version"] for call in calls)

            with pytest.raises(EapiError) as error:
                await connection.run(["show version"])
            assert error.value.code == "eapi_response_uncorrelated"
        finally:
            await connection.aclose()
            await connection.aclose()

    asyncio.run(run())


def test_streaming_eapi_response_size_limit() -> None:
    async def run() -> None:
        connection = EapiConnection()
        await connection.aopen("eos.test", "lab", "lab", None, "eos", {"response_limit": 8})
        await connection.aclose()
        connection.client = httpx.AsyncClient(
            transport=httpx.MockTransport(lambda request: httpx.Response(200, content=b" " * 9))
        )
        try:
            with pytest.raises(EapiError) as error:
                await connection.run(["show version"])
            assert error.value.code == "response_size_exceeded"
        finally:
            await connection.aclose()

    asyncio.run(run())
