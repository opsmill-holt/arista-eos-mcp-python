"""Adapt Nautobot inventory loading to MCP startup and EOS policy."""

from nornir.core.inventory import Inventory
from nornir_nautobot.plugins.inventory.nautobot import NautobotInventory
from pynautobot.core.response import Record


class NautobotSource(NautobotInventory):
    """Keep Nautobot's native inventory and report API failures as exceptions."""

    @property
    def devices(self) -> list[Record]:
        """Fetch devices through the plugin's API client without exiting on filter errors."""
        endpoint = self.pynautobot_obj.dcim.devices
        if self.filter_parameters:
            return endpoint.filter(**self.filter_parameters)
        return endpoint.all()

    def load(self) -> Inventory:
        """Load the native inventory and make fetched custom fields available to EOS policy."""
        with self.api_session:
            inventory = super().load()
            for host in inventory.hosts.values():
                record = host.data["pynautobot_object"]
                host.data["custom_fields"] = vars(record).get("custom_fields", {})
        return inventory
