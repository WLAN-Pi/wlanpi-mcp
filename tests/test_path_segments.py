import httpx
import pytest
import respx
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from wlanpi_mcp.tools import netconfig, network, vlan

CALLS = [
    (network, "get_network_interfaces", "interface", {}),
    (network, "get_ethernet_interface", "interface", {}),
    (network, "get_interface_link_stats", "interface", {}),
    (network, "get_wlan_link", "interface", {}),
    (network, "renew_dhcp_lease", "interface", {}),
    (netconfig, "get_network_config", "id", {}),
    (netconfig, "update_network_config", "id", {"config_update": {}}),
    (netconfig, "activate_network_config", "id", {}),
    (netconfig, "deactivate_network_config", "id", {}),
    (netconfig, "delete_network_config", "id", {}),
    (vlan, "get_vlans", "interface", {}),
    (vlan, "create_vlan", "interface", {"vlan_id": 10}),
    (vlan, "delete_vlan", "interface", {"vlan_id": 10}),
]

BAD_VALUES = ["../../system/reboot?", "..", ".", "eth0/link-stats", "eth0#", "%2e%2e"]


@pytest.mark.parametrize("value", BAD_VALUES)
@pytest.mark.parametrize(("module", "tool", "arg", "extra"), CALLS)
@respx.mock
async def test_path_argument_never_reaches_core(
    client, module, tool, arg, extra, value
):
    route = respx.route().mock(return_value=httpx.Response(200, json={}))
    mcp = MCPServer("test")
    module.register(mcp, client)

    with pytest.raises(ToolError):
        await mcp._tool_manager._tools[tool].run({arg: value, **extra}, Context())

    assert not route.called


@respx.mock
async def test_renew_dhcp_lease_sends_valid_interface(client):
    route = respx.post(
        "https://localhost:31415/api/v1/network/interfaces/eth0.10/renew"
    ).mock(return_value=httpx.Response(200, json={}))
    mcp = MCPServer("test")
    network.register(mcp, client)

    await mcp._tool_manager._tools["renew_dhcp_lease"].run(
        {"interface": "eth0.10"}, Context()
    )

    assert route.called
