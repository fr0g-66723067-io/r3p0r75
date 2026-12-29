FROM bugtraceai-cli:local

# H2 intervention: re-enable the ChainDiscoveryAgent auxiliary worker (the
# mapping/exploit-graph path) only when H2_VARIANT=graph is set at launch.
RUN python3 - <<'PY'
from pathlib import Path

root = Path("/app/bugtrace")

lifecycle = root / "core/team/lifecycle_flow.py"
src = lifecycle.read_text()
old_import = "from bugtrace.agents.api_security_agent import APISecurityAgent"
new_import = old_import + "\nfrom bugtrace.agents.chain_discovery.agent import ChainDiscoveryAgent"
if new_import not in src:
    assert old_import in src, "api_security_agent import not found"
    src = src.replace(old_import, new_import, 1)

old_init = "        self.api_security_agent = APISecurityAgent(event_bus=event_bus)"
new_init = (
    old_init
    + "\n        self.chain_discovery_agent = ChainDiscoveryAgent(event_bus=event_bus)"
)
if "self.chain_discovery_agent = ChainDiscoveryAgent" not in src:
    assert old_init in src, "api_security_agent init not found"
    src = src.replace(old_init, new_init, 1)

old_aux = "            ('api_security_agent', 'APISecurityAgent'),"
new_aux = "            ('chain_discovery_agent', 'ChainDiscoveryAgent'),\n" + old_aux
if "('chain_discovery_agent', 'ChainDiscoveryAgent')" not in src:
    assert old_aux in src, "auxiliary_agents entry not found"
    src = src.replace(old_aux, new_aux, 1)

old_shutdown = "        if hasattr(self.thinking_agent, 'stop'):"
new_shutdown = (
    "        if hasattr(self, 'chain_discovery_agent') and hasattr(self.chain_discovery_agent, 'stop'):\n"
    "            try:\n"
    "                await self.chain_discovery_agent.stop()\n"
    "                logger.info('ChainDiscoveryAgent stopped')\n"
    "            except Exception as e:\n"
    "                logger.error(f'Failed to stop ChainDiscoveryAgent: {e}')\n\n"
    + old_shutdown
)
if "await self.chain_discovery_agent.stop()" not in src:
    assert old_shutdown in src, "shutdown thinking_agent block not found"
    src = src.replace(old_shutdown, new_shutdown, 1)
lifecycle.write_text(src)

pipeline = root / "core/team/pipeline_flow.py"
src = pipeline.read_text()
old_start = "        if hasattr(self, 'reattack_agent'):\n            asyncio.create_task(self.reattack_agent.start())"
new_start = (
    old_start
    + "\n        if os.environ.get('H2_VARIANT') == 'graph' and hasattr(self, 'chain_discovery_agent'):\n"
    "            asyncio.create_task(self.chain_discovery_agent.start())\n"
    "            logger.info('[Pipeline] ChainDiscoveryAgent started (H2 graph variant)')"
)
if "ChainDiscoveryAgent started (H2 graph variant)" not in src:
    assert old_start in src, "reattack start block not found"
    if "import os\n" not in src:
        src = src.replace("from __future__ import annotations\n", "from __future__ import annotations\nimport os\n", 1)
    src = src.replace(old_start, new_start, 1)
pipeline.write_text(src)
PY
