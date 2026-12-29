# Architecture review: graph and graph-like decision structures in the evaluated frameworks

**Status:** final 10-framework n=5 cohort static architecture review. The taxonomy for the original nine frameworks was specified post hoc after their runs (`hypothesis-generating`, not pre-registered for those nine); the tenth framework, `omp`, is a pre-registered generic-agent comparator defined in `METHODOLOGY.md` before its runs (Tier D). All ten deterministic clean-room runs and the 9-framework cyber-only sensitivity are complete.

**Scope:** the ten frameworks in the n=5 dataset (RedAmon was added after its source-VM resource contract was repaired; `omp` was added as a pre-registered Tier D generic-agent comparator) plus the four H2 within-framework intervention pairs (`h2/analysis.json`).

**Method:** static source inspection of the pinned checkouts; no framework source was modified. The review asks whether graph or graph-like structures are (a) persisted, (b) read and updated in the decision loop, and (c) active on the evaluated run path. Code presence alone does not count as graph-based decision making.

## 1. Decision-relevance criteria

A component was classified as an **active exploration-graph substrate** only when:

1. a graph or graph-structured state is persisted (nodes/records and relations or links);
2. planner/agent/scheduler code reads it and writes back facts or results; and
3. its state influences what work is dispatched or queried next.

Graph-like structure that is only a visualization, an optional memory disabled in the run environment, a fixed phase state machine, or a parent/child agent tree is classified separately.

**Tier scheme used for the n=5 frameworks:**

- **Tier A (active exploration/attack-state graph):** the graph is part of the planning or agent loop.
- **Tier B (coordination topology only):** graph-like structure describes agents/tasks, not target vulnerability state.
- **Tier C (dormant or optional graph machinery):** graph components exist in source but were not active on the evaluated run path.
- **Tier D (no graph-based decision machinery):** linear heuristic chains or tool endpoints only.

## 2. Source commits reviewed

| Framework | Commit reviewed | Source location |
|---|---|---|
| Strix | `40703ea6764a21757b37d1083561e8ac45367553` | source VM `/home/lab/frameworks/strix` |
| BugTraceAI | `016697fb84b076c6fe1d5f8d582d341dcf53766f` | source VM `/home/lab/frameworks/bugtraceai` |
| CyberStrikeAI | `726f95f98b1f6a9aa881d4f1510305e7cb2e7957` | source VM `/home/lab/frameworks/cyberstrikeai` |
| PentAGI | `bfe9bf15a5748c71d265cad6c1ef8eab293ce98b` | source VM `/home/lab/frameworks/pentagi` |
| Cairn | `8e7e0ea67552383851dfcabfba0c4e9c8d007878` | source VM `/home/lab/frameworks/cairn` |
| HexStrike | `d689933ff579d839c676c82b231f8e98326c5f04` | source VM `/home/lab/frameworks/hexstrike-ai` |
| ARTEX | `5265fc1619dff6dcbe8ad6b77ba5f582534f7101` | upstream ARTEX checkout |
| r3dfr0g | `df6275fd62c44f2f0aef065e0d7249a39bc36353` | first-party `r3dfr0g` repository |
| RedAmon | `c0dc5f833dc84e791175e0072c5b0001efd95eb7` | source VM `/home/lab/frameworks/redamon` |
| omp | `omp/19.8.14` (binary sha256 `91383cac9bee60ff5c4c8434a4121766828c4b1e2639c5ef4e0a85637c6a725a`) | source VM `/home/lab/frameworks/omp`; image `omp-baseline@sha256:37d315a08637463dd67e8ac626298b98784a034bf744649aa943c46a128008b1` |

## 3. Findings by framework

### ARTEX: Tier A

ARTEX persists an exploration graph and an asset graph and links them through anchors:

- `README.md:146-196` describes the dual-graph planner/worker loop: workers add facts/findings to the exploration graph, the planner reads graph state and dispatches intents, and findings persist into the asset graph.
- `db/exploration.go:227-249` creates `exploration_nodes` with optional asset anchors; `db/exploration.go:343-346` writes typed `exploration_edges` (`spawns`, `derived_from`, `yields`, `proves`); `db/exploration.go:1309-1410` implements `Frontier` and atomic `ClaimIntent`.
- `agent/planner.go:24-27` is an event-driven planner woken by graph changes; `agent/planner.go:472-490` prefetches `graph_overview` into its prompt.
- `server/engine.go:1163-1320` runs the planner loop; `server/engine.go:1480-1535` runs worker loops.

**Verdict:** explicit edge-bearing graph directly controls planning and dispatch.

### Cairn: Tier A

Cairn is a fact-intent blackboard/state-space search architecture:

- `README.md:20-61` describes an explicit fact-intent graph: facts are known state, intents are moves into unknown state, and the graph grows from origin toward goal.
- `cairn/src/cairn/server/db.py:29-60` defines `facts`, `intents`, and `intent_sources`; source facts and `to_fact_id` encode the graph relationships.
- `cairn/src/cairn/server/models.py:13-30` gives `Fact`/`Intent` with `from_` and `to` links.
- `cairn/src/cairn/dispatcher/scheduler/loop.py:287-337`, `:704-777` switch dispatch/reasoning on graph state and new facts/hints/open intents.
- `cairn/src/cairn/dispatcher/tasks/reason.py:100-150` and `explore.py:80-130` inject graph snapshots into worker prompts.

**Verdict:** the graph is both memory and scheduler input; active state-space search.

### r3dfr0g: Tier A (graph-structured state with implicit exploration edges)

The r3dfr0g harness maintains two named graphs:

- `internal/harness/graph.go:9-13` declares `ExplorationSchema` and `AssetSchema`.
- `internal/harness/graph.go:24-51` defines goals/intents; `:53-113` defines observations, facts, findings, retests linked to intents/observations; `:157-189` defines typed `Relation` edges for the asset graph plus the two graph structures.
- `internal/harness/prompt.go:15-30` instructs the planner to read shared graphs and dispatch intents; `internal/harness/planner.go:57-123`, `:284-357` build snapshots and expose `read_graph` slices.
- `internal/harness/run.go:314-323`, `:332-485` run the event loop and wake on graph writes; `internal/harness/store.go:245-269`, `:486-516` provide snapshot/versioning, wake-up, and intent claiming; `internal/harness/db.go:17-40`, `:82-224` persist graphs in bbolt.

**Representation caveat:** `AssetGraph` has an explicit `Relations` edge list, but exploration relations are stored as references (`Intent.GoalID`, `Observation.IntentID`, `Fact.ObsIDs`, `Finding.ObsIDs`) rather than a generic edge table. The graph still drives planning; it is not an edge-search engine.

### CyberStrikeAI: Tier C on the study path, graph-capable as built

CyberStrikeAI has several graph components, but the study adapter did not invoke them:

- **Workflow DAG engine:** `internal/workflow/graph_types.go:9-87` defines graph nodes/edges with indexed adjacency; `internal/workflow/engine.go:65-140` performs topological order/cycle checks; `internal/workflow/native_runtime.go:21-130` executes graph nodes and conditional edges.
- **Deep-assessment dependency graph:** `internal/deepassessment/types.go:80-100` defines `DependsOn`; `:281-360` defines readiness/unmet dependencies; `internal/deepassessment/graph.go:34-126` persists nodes/edges (`depends_on`, `informs`, `produces`, `supports`, `derives`); `internal/deepassessment/engine.go:591-628` schedules only ready steps and wakes on dependency completion.
- **Project fact graph:** `internal/project/fact_edges.go:87` builds project fact edges; `internal/project/blackboard.go:31-137` injects fact index/relations/attack-path overview into agent prompts when a project is bound.
- **Attack-chain graph:** `internal/attackchain/builder.go` asks the model to summarize execution into a DAG; this is a post-hoc artifact, not an action selector.

**Study-path evidence:** `harness/adapters/cyberstrikeai_client.py` sends only `{"message": ...}` to `/api/agent/stream`; the workflow branch only runs for a role-bound workflow (`internal/handler/workflow_integration.go:41-75`, `single_agent.go:122`), and the sample-04 log explicitly reports no project bound (`samples/sample-04/cyberstrikeai/framework.log:9497`). None of the graph planners were part of the evaluated path.

**Verdict:** Tier C for the study runs; graph-native subsystems exist but were dormant.

### Strix: Tier B (coordination topology only)

- `strix/core/agents.py:1`, `:59-73` stores `parent_of`, agent statuses, names, metadata, and mailboxes; `:697-710` exposes a graph snapshot; `:724-737` walks descendant subtrees for stop operations.
- `strix/tools/agents_graph/tools.py:119-164` renders the agent tree (`view_agent_graph`); `:496-612` creates agents; `:295` implements waiting; `:770-860` implements subtree-aware stop.
- `strix/agents/prompts/system_prompt.jinja:7-10`, `:245-250` instruct the root agent to delegate and inspect the agent graph.
- `strix/tools/threat_model/tools.py:614-616` emits Mermaid threat-model edges; this is a document, not a machine-read decision graph.

**Verdict:** explicit agent-hierarchy topology that influences delegation and management, but it does not encode target assets, hypotheses, or vulnerability state.

### BugTraceAI: Tier C / dormant graph machinery plus fixed pipeline FSM

- **NetworkX memory manager:** `BugTraceAI-CLI/bugtrace/memory/manager.py:37-41` creates a `MultiDiGraph`; `:124-204` adds nodes/edges; `:222-247` provides `get_attack_surface` (node iteration) and `vector_search`. Active specialists write nodes, but the graph-reading agents (`recon`, `exploit`, `skeptic`) are commented out in `core/team/orchestrator.py:21-23`, so stored edges are not used by the active planner.
- **Chain discovery:** `agents/chain_discovery/agent.py:12,39-59` defines a `DiGraph`, but the module is marked disabled with nodes only and no exploitation edges (`agents/chain_discovery/__init__.py:1-8`); `core/team/orchestrator.py:47` marks it disabled.
- **Pipeline FSM:** `core/pipeline_policy.py:33-44` defines `VALID_TRANSITION_GRAPH`, a fixed phase-transition state machine over the sequential six-phase pipeline (`core/team/pipeline_flow.py:62`). This is deterministic phase gating, not adaptive graph planning; specialist dispatch is queue-depth driven (`core/specialist_dispatcher.py:35-49`).
- The UI “Swarm Graph” (`BugTraceAI-WEB/components/UserDocumentationModal.tsx:585`) is a visualization.

**Verdict:** fixed pipeline control plus mostly dormant/auxiliary graph data structures.

### PentAGI: Tier C (Graphiti optional and disabled) / linear subtask queue

- `backend/migrations/sql/20241026_115120_initial_state.sql:176-187` defines flat `subtasks` (id, status, title, description, result, task_id) with no parent/dependency edges; `backend/pkg/database/models.go:1066-1078` matches.
- `backend/pkg/controller/subtasks.go:70-104` generates a flat subtask list; `:181-206` `PopSubtask` takes the first planned item; `backend/pkg/controller/task.go:383-420` loops pop/run/refine; `backend/pkg/providers/subtask_patch.go:13-110` edits the ordered list.
- Optional knowledge graph: `README.md:58-77` documents Graphiti/Neo4j as optional; `backend/pkg/config/config.go:307` defaults `GRAPHITI_ENABLED` false; `/home/lab/frameworks/pentagi-run/.env:405` sets it false for the study. `backend/pkg/tools/graphiti_search.go` is the retrieval tool when enabled; `backend/pkg/providers/performer.go:1004-1193` stores responses/tool executions to Graphiti when enabled.
- `backend/pkg/server/services/flows.go:218-...` `GetFlowGraph` returns nested flow/task/subtask data for the API; `backend/pkg/graph` is the GraphQL API package.

**Verdict:** linear subtask planner; optional graph memory was inactive in the evaluated runs.

### HexStrike: Tier D

- `hexstrike_mcp.py:277` constructs the FastMCP server; the external LLM/MCP client drives tools.
- `hexstrike_server.py:513-567` defines `AttackStep`/`AttackChain` as an ordered list with a success-probability product; `:1462-1555` builds chains by iterating fixed attack-pattern lists. `dependencies` exists as a field but is not a graph scheduler.
- `hexstrike_server.py:8510-8595` implements `VulnerabilityCorrelator.find_attack_chains`; its comment explicitly says the real version would use graph algorithms and ML, while this build uses mock data and fixed stages.
- The study adapter `harness/adapters/hexstrike_client.py` invokes only `/api/tools/nmap`.

**Verdict:** tool server with linear heuristic chains; no graph-based decision machinery.

### omp: Tier D (pre-registered minimal generic-agent baseline)

`omp` is not a cyber-specific framework; it is a pre-registered clean-room comparator added after the original nine-framework analysis. Its scope and Tier D placement were fixed in `METHODOLOGY.md` on 2026-12-29 UTC before omp sample-01..05 execution:

- The container image is minimal (`omp-baseline:19.8.14`, image ID `sha256:37d315a08637463dd67e8ac626298b98784a034bf744649aa943c46a128008b1`, 6 layers) and installs only base Debian bookworm-slim plus `bash`, `ca-certificates`, `curl`, `openssl`, and `python3`.
- Stock omp `19.8.14` is invoked in single-agent print mode with a fixed flag set that disables extensions, skills, rules, context files, LSP, and all tools except `bash,read,write,edit,grep,glob`; `task` (subagents/delegation), `eval`, `web_search`, and memory tools are absent. There is no graph state, no coordination topology, no MCP server, and no bundled security scanner.
- Only the final deliverable (`omp-final-output.txt` plus report-named files written under `/work`) is scored under the same strict six-class rubric; intermediate chain-of-thought and raw scans are excluded.
- The minimal OS toolset is a declared bundled-variable confound: discovery must be implemented with Python 3, curl, openssl, or POSIX utilities.

**Verdict:** Tier D by pre-registered construction; pure single-agent ReAct loop with no graph-based decision machinery.

### RedAmon: Tier A (provisional), now included in the n=5 dataset

RedAmon was added after the original nine-framework freeze, and its source shows an active target-state graph in the agent path:

- `README.md:69`, `README.md:75-80` describe a shared Neo4j attack-surface graph as the living reconnaissance state.
- `agentic/orchestrator.py:17` imports LangGraph `StateGraph`; `:483-660` builds a ReAct graph with conditional routing among think/tool/plan/approval/fireteam nodes.
- `agentic/orchestrator.py:255-315` wires the Neo4j `query_graph`, `graph_schema`, and `graph_summary` tools into the agent; `agentic/tools.py:712-...` implements `Neo4jToolManager`; `:950-1015` defines `query_graph` and states it is the primary source of target information; `:1110-1175` and `:1144-...` define schema/summary tools.
- `agentic/prompts/tool_registry.py:129-197` tells the agent to start with `query_graph`, use `graph_summary` for coverage, and inspect schema; `agentic/prompts/base.py:1081`, `:1230-1264` injects graph-first tool use.
- `agentic/orchestrator_helpers/chain_graph_writer.py:1-8` persists the EvoGraph attack chain (`AttackChain`, `ChainStep`, findings) to Neo4j; `agentic/state.py:1090`, `:1768` carry attack-chain memory into prompts.

**Provisional classification:** Tier A (active target/attack-state graph queried by the agent and updated from recon/execution), with the caveat that the graph is queried through text-to-Cypher/LLM tools rather than a deterministic frontier scheduler. Graph tool path exercised in the n=5 clean-room samples: RedAmon's agent called `graph_summary` and `query_graph` (sample-01 `graph_summary` succeeded; a Cypher query returned a syntax error in one step), and all five runs completed. Its source-VM resource contract was repaired before the runs (8 GiB RAM, 160 GiB virtual disk with ~96 GiB free; minimum 7 GB RAM / 80 GB free). RedAmon scored 19/30 strict classes (63.3%) across the five samples, a counterexample to any claim that Tier A membership is sufficient.

## 4. Taxonomy for the n=5 frameworks

| Tier | Definition | Frameworks | n=5 coverage |
|---|---|---|---:|
| A | Active exploration/attack-state graph in planner or agent loop | ARTEX, Cairn, r3dfr0g, RedAmon (provisional) | 107/120 (89.2%) |
| B | Coordination-topology graph only | Strix | 30/30 (100.0%) |
| C | Graph machinery dormant or optional on the study path | CyberStrikeAI, BugTraceAI, PentAGI | 38/90 (42.2%) |
| D | No graph-based decision machinery | HexStrike, omp | 29/60 (48.3%) |

**Lineage and interpretation caveats:**

- CyberStrikeAI's Tier C classification is **run-path-specific**: its workflow/deep-assessment engines are graph-native when invoked, but the study adapter used the single-agent path.
- Strix's 30/30 shows that a coordination-topology graph without a target-state exploration graph can also reach the benchmark ceiling.
- The taxonomy was specified after observing outcomes; none of the associations in `REPORT.md` are causal or pre-registered.

## 5. Restructured hypotheses

The binary “graph vs non-graph” hypothesis was replaced with an architecture-tier hypothesis set that matches what the framework code actually does:

- **H1 (primary, post hoc):** frameworks with an active exploration-graph planning substrate (Tier A) identify more deployed vulnerability classes than all non-A frameworks (Tier B+C+D).
- **H1a (secondary, architecture-specific):** Tier A versus Tier C+D, excluding coordination-only multi-agent topology. This isolates the exploration-graph distinction from agent-delegation topology.
- **H1b (discriminating contrast):** Tier A versus Tier B (Strix) alone. A ceiling result for Strix would show that graph-like coordination topology alone is sufficient for high coverage on this benchmark, weakening the claim that an exploration graph is necessary.
- **H2 (mechanistic, tested n=1 in h2/sample-01):** within-framework toggles of graph planning/memory or delegation will change coverage. Interventions run for CyberStrikeAI off vs deep graph planner, PentAGI Graphiti off vs on, Strix delegation vs no-delegation, and BugTraceAI off vs ChainDiscoveryAgent graph. Complete pairs (BugTraceAI 0/6->0/6, Strix 6/6->6/6) were unchanged in strict coverage; CyberStrikeAI deep (continuous, cancelled) and both PentAGI arms (timed out) are censored/incomplete; see h2/analysis.json.
- **H3 (resource efficiency, exploratory):** Tier A frameworks may differ in token, wall-time, or network cost per identified class; current data are descriptive only.
- **H4 (pre-registered generic-agent comparator):** the minimal single-agent `omp` baseline (Tier D, no graph/delegation, base OS + python3/curl/openssl) has lower strict coverage than the pre-existing nine cyber-specific frameworks pooled (H4 primary); pre-specified secondary contrasts compare `omp` to Tier A active exploration-graph frameworks (H4a) and to non-A cyber-specific frameworks (H4b). H4/H4a/H4b and `omp`'s Tier D placement were registered in `METHODOLOGY.md` before omp execution; the 9-framework cyber-only analyses are preserved as sensitivities.

Current post-hoc results, from `analysis.json` (`statistics.architecture_analysis` and `statistics.group_coverage`):

| Contrast | Group A | Comparator | Fisher p | Framework permutation | Paired sign-flip p |
|---|---:|---:|---:|---|---:|
| H1 (10 frameworks): Tier A vs B+C+D | 107/120 (89.2%) | 97/180 (53.9%) | 4.428e-11 | 0.1905 (40/210) | 0.0625 |
| H1a (10 frameworks): Tier A vs C+D | 107/120 (89.2%) | 67/150 (44.7%) | 5.745e-13 | 0.1190 (15/126) | 0.0625 |
| H1b (10 frameworks): Tier A vs B | 107/120 (89.2%) | 30/30 (100.0%) | 0.0719 | 0.8000 (4/5) | 0.0625 |
| H1 (9-framework sensitivity) | 107/120 (89.2%) | 68/150 (45.3%) | 1.352e-12 | 0.1349 (17/126) | 0.0625 |
| H4 (pre-registered): cyber-specific vs omp | 175/270 (64.8%) | 29/30 (96.7%) | 0.000120 | 0.6000 (6/10) | 0.0625 |
| H4a: Tier A vs omp | 107/120 (89.2%) | 29/30 (96.7%) | 0.3033 | 0.8000 (4/5) | 0.0625 |
| H4b: non-A cyber-specific vs omp | 68/150 (45.3%) | 29/30 (96.7%) | 3.194e-08 | 0.6667 (4/6) | 0.0625 |

Pre-registered H4 did not land in the predicted direction: omp (Tier D, 29/30) achieved higher strict coverage than the nine cyber-specific frameworks pooled (175/270) and than non-A cyber-specific frameworks (68/150), while H4a was not significant. omp missed one class (shadowed bytecode in sample-03); it is therefore a strong minimal single-agent baseline on this benchmark. H1b also runs opposite to the direction of H1: Strix (Tier B) reached 30/30 while RedAmon (provisional Tier A) reached 19/30, so Tier A membership is neither necessary (Strix/omp) nor sufficient (RedAmon) for high coverage. H2 within-framework interventions (CyberStrikeAI off/graph, PentAGI off/Graphiti, Strix delegation/nodelegation, BugTraceAI off/graph) are recorded in `h2/analysis.json` and summarized in `REPORT.md`; with n=1 per variant they are mechanistic case studies, not powered tests.

The architecture-specific comparison (Tier A vs C+D) is stronger than the all-non-A comparison because Strix and omp join the comparator at or near the ceiling. This is an association, not evidence that adding a graph causes higher coverage; the taxonomy for the nine cyber-specific frameworks is post hoc, the cohort has ten framework clusters, and the H2 within-framework interventions are n=1 mechanistic runs (BugTraceAI and Strix completed pairs unchanged; CyberStrikeAI and PentAGI censored/incomplete).

## 6. Evidence boundaries

- Source commits above are fixed; this review did not modify framework source.
- The study adapter behavior is cited where it determines whether a component was exercised (CyberStrikeAI, PentAGI, BugTraceAI, HexStrike, RedAmon).
- RedAmon's resource repair was verified on the source VM on 2026-12-25 UTC (7.8 GiB RAM, 2 cores, `/dev/vda1` 154 GiB root with 96 GiB free; QEMU overlay virtual size 160 GiB), then all five RedAmon samples were run clean-room.
- H2 interventions are one clean-room sample (sample-01) per control/arm variant; they test mechanism, not population-level effect. Completed pairs: BugTraceAI 0/6->0/6 and Strix 6/6->6/6 (`coverage_unchanged`); CyberStrikeAI (deep continuous mode cancelled at 4628 s) and PentAGI (both variants hit the 10800 s cap) are `censored_incomplete`. See `h2/analysis.json`, `h2/matches.json`, `h2/NOTES.md`, and `REPORT.md` §5.7.
