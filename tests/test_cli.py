"""Check the console command contract through Cyclopts."""

from pathlib import Path
from unittest.mock import Mock

import pytest

from eos_mcp import cli
from eos_mcp.runtime import NAME, VERSION


@pytest.mark.parametrize("command", [[], ["serve"]])
def test_serve_accepts_explicit_and_default_commands(
    command: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify both launch forms pass the same settings to the stdio server."""
    inventory = tmp_path / "inventory.yml"
    inventory.write_text("hosts: {leaf: {}}\n", encoding="utf-8")
    create_server = Mock()
    monkeypatch.setattr(cli, "create_server", create_server)

    assert cli.main([*command, "--inventory", str(inventory), "--actor", "lab"]) == 0
    runtime = create_server.call_args.args[0]
    assert runtime.inventory.path == inventory
    assert runtime.config.actor == "lab"
    create_server.return_value.run.assert_called_once_with(transport="stdio", show_banner=False)


@pytest.mark.parametrize(
    "command", [[], ["serve"], ["probe"], ["print-server-info"], ["validate-inventory"]]
)
def test_version_flags_work_for_every_command(
    command: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """Check that the short and long version flags bypass command arguments."""
    for flag in ("-V", "--version"):
        assert cli.main([*command, flag]) == 0
        assert capsys.readouterr().out.strip() == f"{NAME} v{VERSION}"


def test_probe_requires_target(capsys: pytest.CaptureFixture[str]) -> None:
    """Check that Cyclopts rejects probe calls without the target flag."""
    with pytest.raises(SystemExit) as error:
        cli.main(["probe"])
    assert error.value.code == 2
    assert "--target" in capsys.readouterr().err
