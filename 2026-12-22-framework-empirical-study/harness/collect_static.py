#!/usr/bin/env python3
"""Collect reproducible static metrics for a framework on the source VM."""

from __future__ import annotations

import argparse
import fnmatch
import glob
import hashlib
import json
import os
import re
import subprocess
import sys


FRAMEWORKS = {
    "cyberstrikeai": {"repo": "/home/lab/frameworks/cyberstrikeai", "image": "ghcr.io/sycun/cyberstrikeai:latest"},
    "pentagi": {"repo": "/home/lab/frameworks/pentagi", "image": "pentagi:local"},
    "hexstrike": {"repo": "/home/lab/frameworks/hexstrike-ai", "image": "hexstrike-ai:nmap"},
    "cairn": {"repo": "/home/lab/frameworks/cairn", "image": "cairn-app:local", "extra_image": "cairn-worker:local"},
    "strix": {"repo": "/home/lab/frameworks/strix", "image": "strix-cli:local", "extra_image": "ghcr.io/usestrix/strix-sandbox:1.4.2"},
    "bugtraceai": {"repo": "/home/lab/frameworks/bugtraceai", "image": "bugtraceai-cli:local"},
    "redamon": {"repo": "/home/lab/frameworks/redamon", "image": None, "compose_images": True},
    "omp": {"repo": "/home/lab/frameworks/omp", "image": "omp-baseline:19.8.14"},
}


def run(cmd, cwd=None):
    return subprocess.check_output(cmd, cwd=cwd, text=True, stderr=subprocess.DEVNULL).strip()


def count_files(path, pattern="*", exclude_init=False):
    if not os.path.isdir(path):
        return 0
    n = 0
    for root, _, files in os.walk(path):
        for name in files:
            if pattern and not fnmatch.fnmatch(name, pattern):
                continue
            if exclude_init and name == "__init__.py":
                continue
            n += 1
    return n


def image_info(image):
    if not image:
        return {}
    try:
        out = run(["sudo", "docker", "image", "inspect", "--format", "{{.Id}}\t{{.Size}}\t{{.RepoTags}}", image])
        image_id, size, tags = (out.split("\t", 2) + ["", "", ""])[:3]
        return {"image": image, "image_id": image_id, "image_size_bytes": int(size), "repo_tags": tags}
    except Exception as exc:
        return {"image": image, "error": str(exc)}


def compose_images_info(repo):
    """Inspect all unique Docker images referenced by a compose-based framework."""
    images = []
    compose_files = ["-f", os.path.join(repo, "docker-compose.yml")]
    override = os.path.join(repo, "docker-compose.empirical.yml")
    if os.path.isfile(override):
        compose_files.extend(["-f", override])
    env_file = os.path.join(repo, ".env")
    cmd = ["sudo", "docker", "compose"]
    if os.path.isfile(env_file):
        cmd.extend(["--env-file", env_file])
    cmd.extend(compose_files + ["config", "--images"])
    try:
        out = run(cmd, cwd=repo)
        images = [line.strip() for line in out.splitlines() if line.strip()]
    except Exception:
        images = []
    if not images:
        try:
            out = run(["sudo", "docker", "images", "--format", "{{.Repository}}:{{.Tag}}"])
            images = [line.strip() for line in out.splitlines() if line.strip().startswith("redamon")]
        except Exception:
            images = []
    components = []
    seen_ids = set()
    total_bytes = 0
    for img in sorted(set(images)):
        info = image_info(img)
        if not info.get("image_size_bytes"):
            continue
        iid = info.get("image_id")
        if iid and iid in seen_ids:
            continue
        if iid:
            seen_ids.add(iid)
        total_bytes += int(info["image_size_bytes"])
        components.append(info)
    if not components:
        return {}
    return {
        "image": f"compose:{len(components)}_images",
        "image_size_bytes": total_bytes,
        "components": components,
    }


def repo_size(path):
    try:
        return int(run(["du", "-sb", path]).split()[0])
    except Exception:
        return None


def repo_commit(path):
    try:
        return run(["git", "-C", path, "rev-parse", "HEAD"])
    except Exception:
        return None


def tool_counts(framework, repo):
    components = {}
    rule = ""
    if framework == "cyberstrikeai":
        components["native_tool_count"] = len(glob.glob(os.path.join(repo, "tools", "*.yaml")))
        components["skill_count"] = 0
        rule = "native: tools/*.yaml tool recipes"
    elif framework == "pentagi":
        tool_dir = os.path.join(repo, "backend", "pkg", "tools")
        names = set()
        if os.path.isdir(tool_dir):
            for name in os.listdir(tool_dir):
                if not name.endswith(".go") or name.endswith("_test.go"):
                    continue
                text = open(os.path.join(tool_dir, name), encoding="utf-8", errors="ignore").read()
                names.update(re.findall(r"\b([A-Z][A-Za-z0-9]+ToolName)\s*=", text))
        components["native_tool_count"] = len(names)
        components["skill_count"] = 0
        rule = "native: unique *ToolName constants in backend/pkg/tools/*.go (non-test)"
    elif framework == "hexstrike":
        mcp_path = os.path.join(repo, "hexstrike_mcp.py")
        text = open(mcp_path, encoding="utf-8", errors="ignore").read() if os.path.exists(mcp_path) else ""
        components["mcp_tool_count"] = len(re.findall(r"@mcp\.tool\s*\(", text))
        components["native_tool_count"] = 0
        components["skill_count"] = 0
        rule = "mcp: @mcp.tool decorators in hexstrike_mcp.py"
    elif framework == "cairn":
        components["native_tool_count"] = 0
        components["skill_count"] = len(glob.glob(os.path.join(repo, "container", ".agents", "skills", "*", "SKILL.md")))
        rule = "skill: container/.agents/skills/*/SKILL.md; worker uses installed Kali CLI binaries"
    elif framework == "strix":
        tool_dir = os.path.join(repo, "strix", "tools")
        components["native_tool_count"] = count_files(tool_dir, "*.py", exclude_init=True)
        components["skill_count"] = count_files(os.path.join(repo, "strix", "skills"), "*.md")
        rule = "native: strix/tools/**/*.py excluding __init__.py; skill: strix/skills/**/*.md"
    elif framework == "bugtraceai":
        cli = os.path.join(repo, "BugTraceAI-CLI")
        components["native_tool_count"] = count_files(os.path.join(cli, "bugtrace", "tools"), "*.py", exclude_init=True)
        components["agent_count"] = sum(1 for d in glob.glob(os.path.join(cli, "bugtrace", "agents", "*")) if os.path.isdir(d))
        components["skill_count"] = count_files(os.path.join(cli, "bugtrace"), "*.md")
        rule = "native: BugTraceAI-CLI/bugtrace/tools/**/*.py excluding __init__.py; skill: md files under bugtrace; agent dirs recorded separately"
    elif framework == "redamon":
        tools_py = os.path.join(repo, "agentic", "tools.py")
        text = open(tools_py, encoding="utf-8", errors="ignore").read() if os.path.exists(tools_py) else ""
        m = re.search(r"SYSTEM_MCP_TOOL_NAMES\s*=\s*frozenset\(\{(.*?)\}\)", text, re.S)
        components["native_tool_count"] = len(re.findall(r'"([a-zA-Z0-9_]+)"', m.group(1))) if m else 0
        components["skill_count"] = count_files(os.path.join(repo, "agentic", "skills"), "*.md")
        rule = "native: SYSTEM_MCP_TOOL_NAMES literals in agentic/tools.py; skill: agentic/skills/**/*.md"
    elif framework == "omp":
        components["native_tool_count"] = 6
        components["skill_count"] = 0
        components["mcp_tool_count"] = 0
        rule = "native: omp 19.8.14 built-in tools enabled via --tools bash,read,write,edit,grep,glob; task/subagents disabled; no skills/MCP"
    else:
        rule = "unknown"
    total = sum(v for k, v in components.items() if k in ("native_tool_count", "mcp_tool_count", "skill_count") and isinstance(v, int))
    components["tool_count"] = total
    return components, rule


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("framework", choices=sorted(FRAMEWORKS))
    ap.add_argument("--out")
    args = ap.parse_args()
    spec = FRAMEWORKS[args.framework]
    repo = spec["repo"]
    info = compose_images_info(repo) if spec.get("compose_images") else image_info(spec.get("image"))
    if spec.get("extra_image"):
        info["extra_image"] = image_info(spec["extra_image"])
    counts, rule = tool_counts(args.framework, repo)
    result = {
        "framework": args.framework,
        "source_repo": repo,
        "source_commit": repo_commit(repo),
        "source_repo_size_bytes": repo_size(repo),
        "image": info,
        "tool_metrics": counts,
        "tool_count_rule": rule,
    }
    if args.framework == "omp":
        def sha256_file(path):
            try:
                h = hashlib.sha256()
                with open(path, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                        h.update(chunk)
                return h.hexdigest()
            except Exception:
                return None
        result["omp"] = {
            "version": "omp/19.8.14",
            "enabled_tools": ["bash", "read", "write", "edit", "grep", "glob"],
            "subagents_enabled": False,
            "minimal_os_packages": ["bash", "ca-certificates", "curl", "openssl", "python3"],
            "binary_sha256": sha256_file(os.path.join(repo, "omp")),
            "dockerfile_sha256": sha256_file(os.path.join(repo, "Dockerfile")),
            "models_sha256": sha256_file(os.path.join(repo, "omp-models.yml")),
        }
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
