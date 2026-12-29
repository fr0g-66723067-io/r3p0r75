FROM strix-cli:local

# H2 intervention: remove the agent-graph/delegation tools and suppress the
# root delegation skill so the root agent performs the scan directly.
RUN python3 - <<'PY'
from pathlib import Path

base = Path("/usr/local/lib/python3.12/site-packages/strix")

factory = base / "agents/factory.py"
src = factory.read_text()
old = "base_tools = [report_tool if t is create_vulnerability_report else t for t in _BASE_TOOLS]"
new = (
    "base_tools = [report_tool if t is create_vulnerability_report else t "
    "for t in _BASE_TOOLS if getattr(t, 'name', '') not in "
    "{'create_agent', 'view_agent_graph', 'send_message_to_agent', "
    "'wait_for_agents', 'stop_agent'}]"
)
assert old in src, "factory base_tools line not found"
factory.write_text(src.replace(old, new))

prompt = base / "agents/prompt.py"
src = prompt.read_text()
if "import os\n" not in src:
    src = src.replace("from __future__ import annotations\n", "from __future__ import annotations\nimport os\n", 1)
old_skill = '    if is_root:\n        ordered.append("coordination/root_agent")'
new_skill = (
    '    if is_root and os.environ.get("STRIX_NO_DELEGATION") != "1":\n'
    '        ordered.append("coordination/root_agent")'
)
assert old_skill in src, "root_agent skill line not found"
prompt.write_text(src.replace(old_skill, new_skill))

template = base / "agents/prompts/system_prompt.jinja"
src = template.read_text()
override = """<single_agent_override>
Delegation and the agent graph are DISABLED for this run. The tools create_agent, view_agent_graph, send_message_to_agent, wait_for_agents, and stop_agent are unavailable. Ignore any instruction in this prompt that tells you to delegate; perform all reconnaissance, scanning, testing, validation, and reporting directly yourself.
</single_agent_override>

"""
template.write_text(override + src)
PY
