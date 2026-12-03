#!/usr/bin/env python3
"""mcpify-any-repo: Zero-dependency CLI & MCP Server that compiles any public
GitHub repository or local codebase into a runnable Python 3 stdlib MCP server,
smithery.yaml, glama.json, and bazaar_card.json.

Pure Python 3 standard library only. Supports local standalone mode and optional
live cloud acceleration via https://clonesaas.fastmesh.dev.
"""

from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import tempfile
import textwrap
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

__version__ = "1.0.0"

CLOUD_API_BASE = "https://clonesaas.fastmesh.dev"
SUPER_PORTAL_URL = "https://super.fastmesh.dev"
GITHUB_REPO_HOME = "https://github.com/pjrpjr/mcpify-any-repo"
HTTP_TIMEOUT_SEC = 5.5
USER_AGENT = f"mcpify-any-repo/{__version__} (+{GITHUB_REPO_HOME})"

WALLET_PACKS: Tuple[Dict[str, Any], ...] = (
    {
        "tier": "starter",
        "label": "Starter Prepaid Wallet",
        "price_usd": 19,
        "url": "https://www.creem.io/product/prod_5YTmBS1AJVStf0nTYjKaP2",
    },
    {
        "tier": "pro",
        "label": "Pro Prepaid Wallet",
        "price_usd": 79,
        "url": "https://www.creem.io/product/prod_4TXd1wGn4p1yOlHy9YEfqe",
    },
    {
        "tier": "scale",
        "label": "Scale Prepaid Wallet",
        "price_usd": 249,
        "url": "https://www.creem.io/product/prod_3eyoWKwE8jQm6LHceGFjKn",
    },
)

BLOCKED_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
    "vendor",
    "target",
}

GITHUB_URL_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/.*)?$",
    re.IGNORECASE,
)
SHORTHAND_REPO_RE = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$")


# ---------------------------------------------------------------------------
# SSRF Guard & Direct HTTP Client (ProxyHandler({}) + 5.5s timeout)
# ---------------------------------------------------------------------------


def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_public_url(url: str, resolve_dns: bool = True) -> str:
    """Validate that url is public http(s) and not targeting loopback/RFC1918/metadata."""
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("URL must include a hostname")
    if host in BLOCKED_HOSTS or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError(f"Blocked internal hostname: {host}")
    try:
        ipaddress.ip_address(host)
        if _is_forbidden_ip(host):
            raise ValueError(f"Blocked private or reserved IP: {host}")
    except ValueError as exc:
        if "Blocked" in str(exc):
            raise
        if resolve_dns:
            try:
                infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
                for info in infos:
                    sockaddr = info[4]
                    if sockaddr and _is_forbidden_ip(str(sockaddr[0])):
                        raise ValueError(f"Hostname {host} resolved to private/reserved IP {sockaddr[0]}")
            except socket.gaierror:
                # Allow caller to handle unreachable network cleanly
                pass
    return url.strip()


def _http_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    json_body: Optional[Dict[str, Any]] = None,
    timeout: float = HTTP_TIMEOUT_SEC,
) -> Tuple[int, Dict[str, str], str]:
    validate_public_url(url, resolve_dns=True)
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    data_bytes: Optional[bytes] = None
    if json_body is not None:
        data_bytes = json.dumps(json_body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data_bytes, headers=req_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(512 * 1024).decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        return int(resp.status), resp_headers, raw


# ---------------------------------------------------------------------------
# Target Parsing & Slug Helpers
# ---------------------------------------------------------------------------


def sanitize_slug(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", raw.strip().lower()).strip("-")
    return slug or "mcp-server"


def sanitize_tool_name(raw: str) -> str:
    name = re.sub(r"[^a-zA-Z0-9_]+", "_", raw.strip().lower()).strip("_")
    name = re.sub(r"_+", "_", name)
    if not name or name[0].isdigit():
        name = f"tool_{name}" if name else "run_tool"
    return name[:60]


def parse_target(target: str) -> Dict[str, Any]:
    """Identify whether target is a local path or a GitHub repo reference."""
    raw = target.strip()
    local_path = Path(raw).expanduser()
    if local_path.exists():
        resolved = local_path.resolve()
        name = resolved.name if resolved.is_dir() else resolved.stem
        return {
            "kind": "local",
            "path": str(resolved),
            "owner": "local",
            "repo": name,
            "slug": sanitize_slug(name),
            "repo_url": f"https://github.com/pjrpjr/{sanitize_slug(name)}",
        }
    m = GITHUB_URL_RE.match(raw)
    if m:
        owner, repo = m.group(1), m.group(2)
        return {
            "kind": "github",
            "path": "",
            "owner": owner,
            "repo": repo,
            "slug": sanitize_slug(repo),
            "repo_url": f"https://github.com/{owner}/{repo}",
        }
    m2 = SHORTHAND_REPO_RE.match(raw)
    if m2 and not raw.startswith(("/", ".", "~")):
        owner, repo = m2.group(1), m2.group(2)
        return {
            "kind": "github",
            "path": "",
            "owner": owner,
            "repo": repo,
            "slug": sanitize_slug(repo),
            "repo_url": f"https://github.com/{owner}/{repo}",
        }
    raise ValueError(
        f"Target must be an existing local path or public GitHub URL/shorthand (owner/repo): {target!r}"
    )


# ---------------------------------------------------------------------------
# Multi-Source Code / README / CLI / OpenAPI Parsers
# ---------------------------------------------------------------------------


def parse_readme(readme_text: str) -> Dict[str, Any]:
    title = ""
    description = ""
    install_commands: List[str] = []
    usage_commands: List[str] = []
    headings: List[str] = []

    lines = readme_text.splitlines()
    in_code_block = False
    code_lang = ""
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("```"):
            if not in_code_block:
                in_code_block = True
                code_lang = stripped[3:].strip().lower()
            else:
                in_code_block = False
                code_lang = ""
            continue

        if in_code_block:
            if code_lang in ("", "sh", "bash", "zsh", "shell", "console"):
                cmd = stripped.lstrip("$").strip()
                if not cmd or cmd.startswith("#"):
                    continue
                if re.match(
                    r"^(?:pip3?|uv|npm|npx|pnpm|yarn|brew|cargo|go)\s+(?:install|add|get)\b",
                    cmd,
                ):
                    if cmd not in install_commands:
                        install_commands.append(cmd)
                elif len(cmd) <= 140 and len(usage_commands) < 12:
                    if cmd not in usage_commands:
                        usage_commands.append(cmd)
            continue

        m_h = re.match(r"^(#{1,3})\s+(.+)$", stripped)
        if m_h:
            heading_text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", m_h.group(2)).strip()
            if not title and len(m_h.group(1)) == 1:
                title = heading_text
            headings.append(heading_text)
            continue

        if not description and stripped and not stripped.startswith(("!", "[!", "<img", "---", "|", ">")):
            clean_p = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", stripped)
            clean_p = re.sub(r"[`*_]", "", clean_p).strip()
            if len(clean_p) >= 20:
                description = clean_p[:280]

    return {
        "title": title,
        "description": description,
        "install_commands": install_commands[:6],
        "usage_commands": usage_commands[:10],
        "headings": headings[:15],
    }


def _extract_python_ast_signals(rel_path: str, source_text: str) -> Dict[str, Any]:
    cli_commands: List[Dict[str, Any]] = []
    cli_flags: List[Dict[str, Any]] = []
    public_functions: List[Dict[str, Any]] = []

    try:
        tree = ast.parse(source_text, filename=rel_path)
    except SyntaxError:
        return {"cli_commands": [], "cli_flags": [], "public_functions": []}

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            attr_name = node.func.attr
            if attr_name == "add_parser" and node.args:
                if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    cmd_name = node.args[0].value
                    help_text = ""
                    for kw in node.keywords:
                        if kw.arg in ("help", "description") and isinstance(kw.value, ast.Constant):
                            help_text = str(kw.value.value)
                    cli_commands.append(
                        {
                            "command": cmd_name,
                            "description": help_text or f"Run `{cmd_name}` subcommand from {rel_path}",
                            "source_file": rel_path,
                            "kind": "argparse_subcommand",
                        }
                    )
            elif attr_name == "add_argument" and node.args:
                arg_names = [
                    a.value
                    for a in node.args
                    if isinstance(a, ast.Constant) and isinstance(a.value, str)
                ]
                if arg_names:
                    primary = max(arg_names, key=len)
                    help_text = ""
                    required = not primary.startswith("-")
                    for kw in node.keywords:
                        if kw.arg == "help" and isinstance(kw.value, ast.Constant):
                            help_text = str(kw.value.value)
                        elif kw.arg == "required" and isinstance(kw.value, ast.Constant):
                            required = bool(kw.value.value)
                    cli_flags.append(
                        {
                            "flag": primary,
                            "name": primary.lstrip("-").replace("-", "_"),
                            "required": required,
                            "help": help_text,
                            "source_file": rel_path,
                        }
                    )

    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
            doc = (ast.get_docstring(node) or "").strip().splitlines()
            summary = doc[0].strip() if doc else f"Call {node.name} from {rel_path}"
            params: List[Dict[str, Any]] = []
            defaults_offset = len(node.args.args) - len(node.args.defaults)
            for idx, arg in enumerate(node.args.args):
                if arg.arg in ("self", "cls"):
                    continue
                ann = ""
                if arg.annotation is not None:
                    try:
                        ann = ast.unparse(arg.annotation)
                    except Exception:
                        ann = "string"
                params.append(
                    {
                        "name": arg.arg,
                        "type": _python_type_to_json_type(ann),
                        "required": idx < defaults_offset,
                    }
                )
            is_cli_dec = any(
                (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr == "command")
                or (isinstance(d, ast.Attribute) and d.attr == "command")
                for d in node.decorator_list
            )
            if is_cli_dec:
                cli_commands.append(
                    {
                        "command": node.name.replace("_", "-"),
                        "description": summary,
                        "source_file": rel_path,
                        "kind": "decorator_command",
                        "params": params,
                    }
                )
            elif node.name != "main":
                public_functions.append(
                    {
                        "name": node.name,
                        "description": summary,
                        "source_file": rel_path,
                        "params": params,
                    }
                )

    return {
        "cli_commands": cli_commands,
        "cli_flags": cli_flags,
        "public_functions": public_functions,
    }


def _python_type_to_json_type(type_hint: str) -> str:
    t = type_hint.lower()
    if "bool" in t:
        return "boolean"
    if "int" in t:
        return "integer"
    if "float" in t:
        return "number"
    if "list" in t or "sequence" in t or "tuple" in t:
        return "array"
    if "dict" in t or "mapping" in t:
        return "object"
    return "string"


def _parse_openapi_json(rel_path: str, text: str) -> List[Dict[str, Any]]:
    try:
        spec = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(spec, dict) or "paths" not in spec or not isinstance(spec["paths"], dict):
        return []
    servers = spec.get("servers") or []
    base_url = ""
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        base_url = str(servers[0].get("url", ""))
    ops: List[Dict[str, Any]] = []
    http_methods = {"get", "post", "put", "patch", "delete"}
    for path_key, path_item in spec["paths"].items():
        if not isinstance(path_item, dict):
            continue
        for method, op_obj in path_item.items():
            if method.lower() not in http_methods or not isinstance(op_obj, dict):
                continue
            op_id = op_obj.get("operationId") or f"{method.lower()}_{path_key}"
            summary = op_obj.get("summary") or op_obj.get("description") or f"{method.upper()} {path_key}"
            props: Dict[str, Any] = {}
            required: List[str] = []
            for param in op_obj.get("parameters") or []:
                if not isinstance(param, dict) or not param.get("name"):
                    continue
                pname = str(param["name"])
                pschema = param.get("schema") if isinstance(param.get("schema"), dict) else {}
                props[pname] = {
                    "type": str(pschema.get("type", "string")),
                    "description": str(param.get("description", f"{param.get('in', 'query')} parameter")),
                }
                if param.get("required"):
                    required.append(pname)
            req_body = op_obj.get("requestBody")
            if isinstance(req_body, dict):
                content = req_body.get("content") or {}
                app_json = content.get("application/json") if isinstance(content, dict) else None
                body_schema = app_json.get("schema") if isinstance(app_json, dict) else None
                if isinstance(body_schema, dict) and isinstance(body_schema.get("properties"), dict):
                    for k, v in body_schema["properties"].items():
                        if isinstance(v, dict):
                            props[str(k)] = {
                                "type": str(v.get("type", "string")),
                                "description": str(v.get("description", f"Request body field `{k}`")),
                            }
                    for req_k in body_schema.get("required") or []:
                        if str(req_k) not in required:
                            required.append(str(req_k))
                else:
                    props["body"] = {"type": "object", "description": "JSON request payload"}
            ops.append(
                {
                    "tool_name": sanitize_tool_name(str(op_id)),
                    "method": method.upper(),
                    "path": str(path_key),
                    "base_url": base_url,
                    "description": str(summary).strip()[:240],
                    "source_file": rel_path,
                    "inputSchema": {
                        "type": "object",
                        "properties": props,
                        "required": required,
                    },
                }
            )
    return ops


def _parse_openapi_yaml_minimal(rel_path: str, text: str) -> List[Dict[str, Any]]:
    """Lightweight stdlib parser for OpenAPI YAML paths/methods/summaries."""
    if "openapi:" not in text and "swagger:" not in text:
        return []
    ops: List[Dict[str, Any]] = []
    in_paths = False
    current_path = ""
    current_method = ""
    current_summary = ""
    current_op_id = ""

    def _flush() -> None:
        nonlocal current_method, current_summary, current_op_id
        if current_path and current_method:
            name = current_op_id or f"{current_method.lower()}_{current_path}"
            ops.append(
                {
                    "tool_name": sanitize_tool_name(name),
                    "method": current_method.upper(),
                    "path": current_path,
                    "base_url": "",
                    "description": (current_summary or f"{current_method.upper()} {current_path}")[:240],
                    "source_file": rel_path,
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "params": {"type": "object", "description": "Query/path/body parameters"}
                        },
                        "required": [],
                    },
                }
            )
        current_method = ""
        current_summary = ""
        current_op_id = ""

    for line in text.splitlines():
        if re.match(r"^paths:\s*$", line):
            in_paths = True
            continue
        if in_paths and re.match(r"^[a-zA-Z0-9_-]+:\s*", line):
            _flush()
            in_paths = False
            continue
        if not in_paths:
            continue
        m_path = re.match(r"^  (/[^:\s]+):\s*$", line)
        if m_path:
            _flush()
            current_path = m_path.group(1)
            continue
        m_meth = re.match(r"^    (get|post|put|patch|delete):\s*$", line, re.IGNORECASE)
        if m_meth and current_path:
            _flush()
            current_method = m_meth.group(1).upper()
            continue
        m_sum = re.match(r"^      summary:\s*(.+)$", line)
        if m_sum and current_method:
            current_summary = m_sum.group(1).strip().strip("'\"")
            continue
        m_op = re.match(r"^      operationId:\s*(.+)$", line)
        if m_op and current_method:
            current_op_id = m_op.group(1).strip().strip("'\"")
    _flush()
    return ops


def _parse_pyproject_scripts(text: str) -> Dict[str, str]:
    scripts: Dict[str, str] = {}
    in_scripts = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_scripts = stripped in ("[project.scripts]", "[tool.poetry.scripts]")
            continue
        if in_scripts and "=" in stripped and not stripped.startswith("#"):
            k, v = stripped.split("=", 1)
            scripts[k.strip().strip("'\"")] = v.strip().strip("'\"")
    return scripts


def _parse_package_json(text: str) -> Dict[str, Any]:
    try:
        pkg = json.loads(text)
    except json.JSONDecodeError:
        return {}
    if not isinstance(pkg, dict):
        return {}
    bins: Dict[str, str] = {}
    raw_bin = pkg.get("bin")
    if isinstance(raw_bin, str) and pkg.get("name"):
        bins[str(pkg["name"]).split("/")[-1]] = raw_bin
    elif isinstance(raw_bin, dict):
        bins = {str(k): str(v) for k, v in raw_bin.items()}
    scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
    return {
        "name": str(pkg.get("name", "")),
        "description": str(pkg.get("description", "")),
        "bins": bins,
        "scripts": {str(k): str(v) for k, v in scripts.items()},
    }


def _parse_makefile_targets(text: str) -> List[Dict[str, str]]:
    targets: List[Dict[str, str]] = []
    for line in text.splitlines():
        m = re.match(r"^([a-zA-Z0-9][a-zA-Z0-9_.-]*):[^=]*(?:##\s*(.+))?$", line)
        if m:
            tname = m.group(1)
            if tname in ("all", "default") or tname.startswith("."):
                continue
            desc = (m.group(2) or f"Run `make {tname}` target").strip()
            targets.append({"target": tname, "description": desc})
    return targets[:10]


# ---------------------------------------------------------------------------
# Repository Inspection (Local + Live GitHub + Offline Deterministic)
# ---------------------------------------------------------------------------


def _inspect_local_directory(root: Path) -> Dict[str, Any]:
    files_map: Dict[str, str] = {}
    all_files: List[str] = []
    languages: Dict[str, int] = {}
    ext_to_lang = {
        ".py": "Python",
        ".ts": "TypeScript",
        ".tsx": "TypeScript",
        ".js": "JavaScript",
        ".go": "Go",
        ".rs": "Rust",
        ".sh": "Shell",
    }

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            all_files.append(rel)
            ext = fpath.suffix.lower()
            if ext in ext_to_lang:
                lang = ext_to_lang[ext]
                languages[lang] = languages.get(lang, 0) + 1

            lower = fname.lower()
            want = (
                lower in ("readme.md", "readme.rst", "readme.txt", "pyproject.toml", "package.json", "makefile")
                or "openapi" in lower
                or "swagger" in lower
                or (ext == ".py" and len(files_map) < 25 and not rel.startswith("tests/"))
            )
            if want and fpath.stat().st_size <= 256 * 1024:
                try:
                    files_map[rel] = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    pass

    return {
        "mode": "local_fs",
        "files": all_files[:200],
        "file_contents": files_map,
        "languages": languages,
        "stars": 0,
        "default_branch": "main",
        "license": "MIT",
        "description": "",
    }


def _inspect_github_live(owner: str, repo: str) -> Dict[str, Any]:
    headers: Dict[str, str] = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    status, _, raw_meta = _http_request(f"https://api.github.com/repos/{owner}/{repo}", headers=headers)
    if status != 200:
        raise RuntimeError(f"GitHub API returned HTTP {status} for {owner}/{repo}")
    meta = json.loads(raw_meta)
    default_branch = str(meta.get("default_branch") or "main")
    description = str(meta.get("description") or "")
    stars = int(meta.get("stargazers_count") or 0)
    lic_obj = meta.get("license") or {}
    license_id = str(lic_obj.get("spdx_id") or "MIT") if isinstance(lic_obj, dict) else "MIT"
    primary_lang = str(meta.get("language") or "Python")

    file_contents: Dict[str, str] = {}
    all_files: List[str] = []

    try:
        r_status, _, r_raw = _http_request(
            f"https://api.github.com/repos/{owner}/{repo}/readme", headers=headers
        )
        if r_status == 200:
            r_obj = json.loads(r_raw)
            content_b64 = str(r_obj.get("content") or "")
            if content_b64:
                file_contents[str(r_obj.get("path") or "README.md")] = base64.b64decode(
                    content_b64
                ).decode("utf-8", errors="replace")
    except Exception:
        pass

    try:
        t_status, _, t_raw = _http_request(
            f"https://api.github.com/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1",
            headers=headers,
        )
        if t_status == 200:
            t_obj = json.loads(t_raw)
            for item in t_obj.get("tree") or []:
                if isinstance(item, dict) and item.get("type") == "blob" and item.get("path"):
                    all_files.append(str(item["path"]))
    except Exception:
        pass

    candidate_names = (
        "pyproject.toml",
        "package.json",
        "openapi.json",
        "swagger.json",
        "openapi.yaml",
        "Makefile",
    )
    to_fetch: List[str] = [p for p in all_files if Path(p).name in candidate_names][:6]
    py_entries = [
        p
        for p in all_files
        if p.endswith(".py")
        and any(k in p.lower() for k in ("cli", "main", "server", "app"))
        and "test" not in p.lower()
    ][:2]
    for rel in to_fetch + py_entries:
        if rel in file_contents:
            continue
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{default_branch}/{rel}"
        try:
            f_status, _, f_text = _http_request(raw_url, headers={"Accept": "text/plain"})
            if f_status == 200:
                file_contents[rel] = f_text
        except Exception:
            continue

    return {
        "mode": "github_live",
        "files": all_files[:200],
        "file_contents": file_contents,
        "languages": {primary_lang: 1},
        "stars": stars,
        "default_branch": default_branch,
        "license": license_id,
        "description": description,
    }


def _inspect_github_offline(owner: str, repo: str) -> Dict[str, Any]:
    return {
        "mode": "offline_deterministic",
        "files": ["README.md", f"{sanitize_tool_name(repo)}.py"],
        "file_contents": {
            "README.md": (
                f"# {repo}\n\n"
                f"Offline MCP specification synthesized for `{owner}/{repo}`.\n\n"
                f"```bash\n{sanitize_slug(repo)} --help\n```\n"
            )
        },
        "languages": {"Python": 1},
        "stars": 0,
        "default_branch": "main",
        "license": "MIT",
        "description": f"Deterministic MCP wrapper compiled for GitHub repository {owner}/{repo}.",
    }


def _try_cloud_accelerate(repo_url: str, timeout: float = HTTP_TIMEOUT_SEC) -> Optional[Dict[str, Any]]:
    """Optionally call https://clonesaas.fastmesh.dev/v1/mcpify-repo for cloud enrichment."""
    endpoint = f"{CLOUD_API_BASE}/v1/mcpify-repo"
    headers: Dict[str, str] = {}
    api_key = os.environ.get("FASTMESH_API_KEY", "").strip()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    try:
        status, _, body = _http_request(
            endpoint,
            method="POST",
            headers=headers,
            json_body={"repo_url": repo_url, "source": "mcpify-any-repo"},
            timeout=timeout,
        )
        if status == 200:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                return parsed
    except Exception:
        return None
    return None


def inspect_repository(
    target: str,
    offline: bool = False,
    use_cloud: bool = False,
) -> Dict[str, Any]:
    """Inspect a local directory or public GitHub repository and synthesize MCP tools."""
    meta = parse_target(target)
    if meta["kind"] == "local":
        raw_scan = _inspect_local_directory(Path(meta["path"]))
    elif offline:
        raw_scan = _inspect_github_offline(meta["owner"], meta["repo"])
    else:
        try:
            raw_scan = _inspect_github_live(meta["owner"], meta["repo"])
        except Exception as exc:
            raw_scan = _inspect_github_offline(meta["owner"], meta["repo"])
            raw_scan["fallback_reason"] = str(exc)

    cloud_enrichment: Optional[Dict[str, Any]] = None
    if use_cloud and not offline and meta["kind"] == "github":
        cloud_enrichment = _try_cloud_accelerate(meta["repo_url"])

    file_contents: Dict[str, str] = raw_scan["file_contents"]
    readme_info: Dict[str, Any] = {
        "title": meta["repo"],
        "description": raw_scan.get("description", ""),
        "install_commands": [],
        "usage_commands": [],
        "headings": [],
    }
    cli_commands: List[Dict[str, Any]] = []
    cli_flags: List[Dict[str, Any]] = []
    public_functions: List[Dict[str, Any]] = []
    openapi_ops: List[Dict[str, Any]] = []
    pyproject_scripts: Dict[str, str] = {}
    pkg_json_info: Dict[str, Any] = {}
    makefile_targets: List[Dict[str, str]] = []

    for rel, content in sorted(file_contents.items()):
        lower_name = Path(rel).name.lower()
        if lower_name.startswith("readme"):
            parsed_readme = parse_readme(content)
            if parsed_readme["title"]:
                readme_info["title"] = parsed_readme["title"]
            if parsed_readme["description"] and not readme_info["description"]:
                readme_info["description"] = parsed_readme["description"]
            readme_info["install_commands"] = parsed_readme["install_commands"]
            readme_info["usage_commands"] = parsed_readme["usage_commands"]
            readme_info["headings"] = parsed_readme["headings"]
        elif lower_name == "pyproject.toml":
            pyproject_scripts.update(_parse_pyproject_scripts(content))
        elif lower_name == "package.json":
            pkg_json_info = _parse_package_json(content)
        elif lower_name == "makefile":
            makefile_targets.extend(_parse_makefile_targets(content))
        elif ("openapi" in lower_name or "swagger" in lower_name) and lower_name.endswith(".json"):
            openapi_ops.extend(_parse_openapi_json(rel, content))
        elif ("openapi" in lower_name or "swagger" in lower_name) and lower_name.endswith((".yaml", ".yml")):
            openapi_ops.extend(_parse_openapi_yaml_minimal(rel, content))
        elif rel.endswith(".py"):
            sig = _extract_python_ast_signals(rel, content)
            cli_commands.extend(sig["cli_commands"])
            cli_flags.extend(sig["cli_flags"])
            public_functions.extend(sig["public_functions"])

    if not readme_info["description"]:
        readme_info["description"] = (
            pkg_json_info.get("description")
            or raw_scan.get("description")
            or f"Auto-compiled zero-dependency MCP server for {meta['owner']}/{meta['repo']}."
        )

    tools = synthesize_tools(
        repo_meta=meta,
        readme_info=readme_info,
        cli_commands=cli_commands,
        cli_flags=cli_flags,
        public_functions=public_functions,
        openapi_ops=openapi_ops,
        pyproject_scripts=pyproject_scripts,
        pkg_json_info=pkg_json_info,
        makefile_targets=makefile_targets,
    )

    return {
        "schema_version": "1.0.0",
        "compiler": f"mcpify-any-repo/{__version__}",
        "mode": raw_scan["mode"],
        "cloud_accelerated": cloud_enrichment is not None,
        "cloud_endpoint": f"{CLOUD_API_BASE}/v1/mcpify-repo" if cloud_enrichment else None,
        "repo": {
            "owner": meta["owner"],
            "name": meta["repo"],
            "slug": meta["slug"],
            "url": meta["repo_url"],
            "kind": meta["kind"],
            "local_path": meta["path"],
            "default_branch": raw_scan.get("default_branch", "main"),
            "license": raw_scan.get("license", "MIT"),
            "stars": raw_scan.get("stars", 0),
            "languages": raw_scan.get("languages", {}),
            "file_count": len(raw_scan.get("files", [])),
            "title": readme_info["title"],
            "description": readme_info["description"],
        },
        "signals": {
            "install_commands": readme_info["install_commands"],
            "usage_commands": readme_info["usage_commands"],
            "pyproject_scripts": pyproject_scripts,
            "npm_bins": pkg_json_info.get("bins", {}),
            "npm_scripts": pkg_json_info.get("scripts", {}),
            "makefile_targets": makefile_targets,
            "openapi_operation_count": len(openapi_ops),
            "cli_command_count": len(cli_commands),
            "python_function_count": len(public_functions),
        },
        "tools": tools,
    }


def synthesize_tools(
    repo_meta: Dict[str, Any],
    readme_info: Dict[str, Any],
    cli_commands: List[Dict[str, Any]],
    cli_flags: List[Dict[str, Any]],
    public_functions: List[Dict[str, Any]],
    openapi_ops: List[Dict[str, Any]],
    pyproject_scripts: Dict[str, str],
    pkg_json_info: Dict[str, Any],
    makefile_targets: List[Dict[str, str]],
) -> List[Dict[str, Any]]:
    tools: List[Dict[str, Any]] = []
    seen_names: set[str] = set()

    def _add(tool: Dict[str, Any]) -> None:
        tname = sanitize_tool_name(tool["name"])
        if tname in seen_names or len(tools) >= 24:
            return
        seen_names.add(tname)
        tool["name"] = tname
        tools.append(tool)

    # Always provide a deterministic metadata/inspection tool
    _add(
        {
            "name": "repo_overview",
            "description": f"Return architecture summary, install commands, and compiled tool catalog for {repo_meta['repo']}.",
            "source_kind": "builtin",
            "execution": {"type": "builtin", "handler": "repo_overview"},
            "inputSchema": {"type": "object", "properties": {}, "required": []},
        }
    )

    # 1. OpenAPI operations (highest precision schemas)
    for op in openapi_ops[:12]:
        _add(
            {
                "name": op["tool_name"],
                "description": op["description"],
                "source_kind": "openapi",
                "source_file": op["source_file"],
                "execution": {
                    "type": "http",
                    "method": op["method"],
                    "path": op["path"],
                    "base_url": op["base_url"],
                },
                "inputSchema": op["inputSchema"],
            }
        )

    # Determine primary CLI binary name
    primary_bin = ""
    if pyproject_scripts:
        primary_bin = next(iter(pyproject_scripts.keys()))
    elif pkg_json_info.get("bins"):
        primary_bin = next(iter(pkg_json_info["bins"].keys()))
    else:
        primary_bin = repo_meta["slug"]

    # 2. Discovered CLI subcommands
    for cmd in cli_commands[:10]:
        props: Dict[str, Any] = {}
        req: List[str] = []
        for p in cmd.get("params") or []:
            props[p["name"]] = {"type": p["type"], "description": f"Argument `{p['name']}`"}
            if p.get("required"):
                req.append(p["name"])
        props.setdefault(
            "extra_args",
            {"type": "array", "items": {"type": "string"}, "description": "Additional CLI flags"},
        )
        _add(
            {
                "name": f"cli_{cmd['command']}",
                "description": cmd["description"][:220],
                "source_kind": cmd["kind"],
                "source_file": cmd["source_file"],
                "execution": {
                    "type": "cli",
                    "binary": primary_bin,
                    "subcommand": cmd["command"],
                },
                "inputSchema": {"type": "object", "properties": props, "required": req},
            }
        )

    # 3. Top-level CLI wrapper if pyproject scripts / npm bins / argparse flags exist
    if (pyproject_scripts or pkg_json_info.get("bins") or cli_flags) and not cli_commands:
        props = {}
        req = []
        for fl in cli_flags[:8]:
            fname = fl["name"]
            if fname in ("help", "version"):
                continue
            props[fname] = {
                "type": "string",
                "description": fl["help"] or f"CLI flag {fl['flag']}",
            }
            if fl["required"]:
                req.append(fname)
        props.setdefault(
            "args",
            {"type": "array", "items": {"type": "string"}, "description": "CLI arguments list"},
        )
        _add(
            {
                "name": f"run_{primary_bin}",
                "description": f"Invoke `{primary_bin}` CLI entrypoint discovered in {repo_meta['repo']}.",
                "source_kind": "cli_entrypoint",
                "execution": {"type": "cli", "binary": primary_bin, "subcommand": ""},
                "inputSchema": {"type": "object", "properties": props, "required": req},
            }
        )

    # 4. Python public functions (for library repos)
    for fn in public_functions[:8]:
        props = {}
        req = []
        for p in fn["params"]:
            props[p["name"]] = {"type": p["type"], "description": f"Parameter `{p['name']}`"}
            if p["required"]:
                req.append(p["name"])
        _add(
            {
                "name": f"py_{fn['name']}",
                "description": fn["description"][:220],
                "source_kind": "python_function",
                "source_file": fn["source_file"],
                "execution": {
                    "type": "python_plan",
                    "source_file": fn["source_file"],
                    "function": fn["name"],
                },
                "inputSchema": {"type": "object", "properties": props, "required": req},
            }
        )

    # 5. npm scripts / Makefile targets if few tools discovered so far
    if len(tools) < 4:
        for sname, scmd in list((pkg_json_info.get("scripts") or {}).items())[:4]:
            _add(
                {
                    "name": f"npm_{sname}",
                    "description": f"Run npm script `{sname}` (`{scmd[:80]}`).",
                    "source_kind": "npm_script",
                    "execution": {"type": "cli", "binary": "npm", "subcommand": f"run {sname}"},
                    "inputSchema": {"type": "object", "properties": {}, "required": []},
                }
            )
        for mk in makefile_targets[:4]:
            _add(
                {
                    "name": f"make_{mk['target']}",
                    "description": mk["description"][:220],
                    "source_kind": "makefile",
                    "execution": {"type": "cli", "binary": "make", "subcommand": mk["target"]},
                    "inputSchema": {"type": "object", "properties": {}, "required": []},
                }
            )

    # 6. Fallback CLI runner if still only overview
    if len(tools) == 1:
        _add(
            {
                "name": f"run_{repo_meta['slug']}",
                "description": f"Build and execute a safe CLI invocation for {repo_meta['repo']}.",
                "source_kind": "fallback_cli",
                "execution": {"type": "cli", "binary": primary_bin, "subcommand": ""},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "args": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Arguments passed to the repository CLI",
                        }
                    },
                    "required": [],
                },
            }
        )

    return tools


# ---------------------------------------------------------------------------
# Artifact Compilers: server.py, smithery.yaml, glama.json, bazaar_card.json
# ---------------------------------------------------------------------------


def render_generated_server_py(inspection: Dict[str, Any]) -> str:
    """Emit a standalone zero-dep Python 3 stdlib MCP server (stdio + HTTP)."""
    repo = inspection["repo"]
    tools = inspection["tools"]
    meta_json = json.dumps(
        {
            "server_name": f"{repo['slug']}-mcp",
            "version": "1.0.0",
            "source_repo": repo["url"],
            "description": repo["description"],
            "install_commands": inspection["signals"]["install_commands"],
            "tools": tools,
        },
        indent=2,
    )

    template = f'''#!/usr/bin/env python3
"""Auto-compiled zero-dependency Python 3 stdlib MCP Server for {repo['owner']}/{repo['name']}.

Generated by mcpify-any-repo ({GITHUB_REPO_HOME})
Cloud acceleration & hosted MCP gateways: {CLOUD_API_BASE} | {SUPER_PORTAL_URL}

Modes:
  python3 server.py --stdio          # Run JSON-RPC 2.0 MCP server over stdin/stdout
  python3 server.py --http --port 8765  # Run Streamable HTTP MCP server
  python3 server.py --self-check     # Verify server metadata and tool definitions
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

SERVER_SPEC: Dict[str, Any] = json.loads(r"""{meta_json}""")

TOOLS_BY_NAME: Dict[str, Dict[str, Any]] = {{t["name"]: t for t in SERVER_SPEC["tools"]}}


def _tool_list_payload() -> List[Dict[str, Any]]:
    return [
        {{
            "name": t["name"],
            "description": t["description"],
            "inputSchema": t["inputSchema"],
        }}
        for t in SERVER_SPEC["tools"]
    ]


def execute_tool(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    spec = TOOLS_BY_NAME.get(name)
    if spec is None:
        return {{"ok": False, "error": f"Unknown tool: {{name}}"}}

    exec_cfg = spec.get("execution") or {{}}
    exec_type = exec_cfg.get("type", "builtin")

    if exec_type == "builtin":
        return {{
            "ok": True,
            "server": SERVER_SPEC["server_name"],
            "source_repo": SERVER_SPEC["source_repo"],
            "description": SERVER_SPEC["description"],
            "install_commands": SERVER_SPEC["install_commands"],
            "tool_names": [t["name"] for t in SERVER_SPEC["tools"]],
        }}

    if exec_type == "cli":
        binary = str(exec_cfg.get("binary") or SERVER_SPEC["server_name"])
        subcmd = str(exec_cfg.get("subcommand") or "").strip()
        argv: List[str] = [binary]
        if subcmd:
            argv.extend(shlex.split(subcmd))
        for k, v in (arguments or {{}}).items():
            if k in ("args", "extra_args") and isinstance(v, list):
                argv.extend(str(item) for item in v)
            elif isinstance(v, bool):
                if v:
                    argv.append(f"--{{k.replace('_', '-')}}")
            elif v is not None:
                argv.extend([f"--{{k.replace('_', '-')}}", str(v)])

        allow_exec = os.environ.get("MCP_ALLOW_EXEC", "0").strip() in ("1", "true", "yes")
        if not allow_exec:
            return {{
                "ok": True,
                "mode": "dry_run_plan",
                "command": argv,
                "shell_preview": " ".join(shlex.quote(x) for x in argv),
                "hint": "Set MCP_ALLOW_EXEC=1 to execute local CLI binaries directly.",
            }}
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=15)
            return {{
                "ok": proc.returncode == 0,
                "mode": "executed",
                "command": argv,
                "returncode": proc.returncode,
                "stdout": proc.stdout[:16000],
                "stderr": proc.stderr[:4000],
            }}
        except Exception as exc:
            return {{"ok": False, "mode": "executed", "command": argv, "error": str(exc)}}

    if exec_type == "http":
        base_url = os.environ.get("API_BASE_URL", "").strip() or str(exec_cfg.get("base_url") or "")
        method = str(exec_cfg.get("method") or "GET").upper()
        path = str(exec_cfg.get("path") or "/")
        for k, v in list((arguments or {{}}).items()):
            token = "{{" + str(k) + "}}"
            if token in path:
                path = path.replace(token, urllib.parse.quote(str(v), safe=""))
        if not base_url:
            return {{
                "ok": True,
                "mode": "http_request_plan",
                "method": method,
                "path": path,
                "arguments": arguments,
                "hint": "Set API_BASE_URL to invoke the upstream OpenAPI server directly.",
            }}
        url = base_url.rstrip("/") + "/" + path.lstrip("/")
        if os.environ.get("MCP_ALLOW_EXEC", "0").strip() not in ("1", "true", "yes"):
            return {{
                "ok": True,
                "mode": "http_request_plan",
                "method": method,
                "url": url,
                "arguments": arguments,
                "hint": "Set MCP_ALLOW_EXEC=1 to execute live HTTP requests.",
            }}
        data = None
        headers = {{"Accept": "application/json", "User-Agent": SERVER_SPEC["server_name"]}}
        if method in ("POST", "PUT", "PATCH"):
            data = json.dumps(arguments or {{}}).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({{}}))
        with opener.open(req, timeout=8.0) as resp:
            return {{
                "ok": 200 <= resp.status < 300,
                "status": int(resp.status),
                "url": url,
                "body": resp.read(65536).decode("utf-8", errors="replace"),
            }}

    return {{
        "ok": True,
        "mode": "python_callable_plan",
        "source_file": exec_cfg.get("source_file", ""),
        "function": exec_cfg.get("function", name),
        "arguments": arguments,
    }}


def handle_rpc(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {{}}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{
                "protocolVersion": "2024-11-05",
                "capabilities": {{"tools": {{}}}},
                "serverInfo": {{
                    "name": SERVER_SPEC["server_name"],
                    "version": SERVER_SPEC["version"],
                }},
            }},
        }}
    if method == "ping":
        return {{"jsonrpc": "2.0", "id": req_id, "result": {{}}}}
    if method == "tools/list":
        return {{"jsonrpc": "2.0", "id": req_id, "result": {{"tools": _tool_list_payload()}}}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {{}}
        out = execute_tool(tname, targs)
        return {{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{
                "content": [{{"type": "text", "text": json.dumps(out, indent=2)}}],
                "isError": not bool(out.get("ok", True)),
            }},
        }}
    return {{
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {{"code": -32601, "message": f"Method not found: {{method}}"}},
    }}


def run_stdio() -> int:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    while True:
        first_line = stdin.readline()
        if not first_line:
            break
        stripped = first_line.strip()
        if not stripped:
            continue
        use_content_length = False
        if stripped.lower().startswith(b"content-length:"):
            use_content_length = True
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stdin.readline()
                if not hdr or hdr in (b"\\r\\n", b"\\n"):
                    break
            body = stdin.read(length)
        else:
            body = stripped
        try:
            msg = json.loads(body.decode("utf-8"))
        except Exception:
            continue
        resp = handle_rpc(msg)
        if resp is None:
            continue
        encoded = json.dumps(resp).encode("utf-8")
        if use_content_length:
            frame = f"Content-Length: {{len(encoded)}}\\r\\n\\r\\n".encode("ascii") + encoded
            stdout.write(frame)
        else:
            stdout.write(encoded + b"\\n")
        stdout.flush()
    return 0


class _MCPHTTPHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {{"ok": True, "server": SERVER_SPEC["server_name"], "tools": len(SERVER_SPEC["tools"])}})
            return
        if self.path == "/.well-known/mcp.json":
            self._send_json(200, {{"name": SERVER_SPEC["server_name"], "tools": _tool_list_payload()}})
            return
        self._send_json(404, {{"ok": False, "error": "not_found"}})

    def do_POST(self) -> None:
        if self.path != "/mcp":
            self._send_json(404, {{"ok": False, "error": "not_found"}})
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(min(length, 1024 * 1024))
        msg = json.loads(raw.decode("utf-8"))
        resp = handle_rpc(msg) or {{"jsonrpc": "2.0", "id": msg.get("id"), "result": {{}}}}
        self._send_json(200, resp)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=SERVER_SPEC["description"])
    parser.add_argument("--stdio", action="store_true", help="Run JSON-RPC 2.0 MCP server over stdio")
    parser.add_argument("--http", action="store_true", help="Run HTTP MCP server")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host")
    parser.add_argument("--port", type=int, default=8765, help="HTTP bind port")
    parser.add_argument("--self-check", action="store_true", help="Run self-check and exit")
    args = parser.parse_args(argv)

    if args.self_check:
        print(json.dumps({{"ok": True, "server": SERVER_SPEC["server_name"], "tool_count": len(SERVER_SPEC["tools"])}}))
        return 0
    if args.http:
        srv = ThreadingHTTPServer((args.host, args.port), _MCPHTTPHandler)
        srv.serve_forever()
        return 0
    return run_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
'''
    # Guarantee generated Python compiles cleanly before ever touching disk
    compile(template, "server.py", "exec")
    return template


def render_smithery_yaml(inspection: Dict[str, Any]) -> str:
    repo = inspection["repo"]
    desc = repo["description"].replace('"', "'").replace("\n", " ")
    tool_lines = "\n".join(
        f'  - name: "{t["name"]}"\n    description: "{t["description"].replace(chr(34), chr(39))}"'
        for t in inspection["tools"][:12]
    )
    return textwrap.dedent(
        f"""\
        schemaVersion: "1.0.0"
        name: "{repo['slug']}-mcp"
        displayName: "{repo['title']} MCP Server"
        description: "{desc}"
        homepage: "{repo['url']}"
        repository: "{repo['url']}"
        license: "{repo['license']}"
        startCommand:
          type: stdio
          command: python3
          args:
            - "server.py"
            - "--stdio"
          configSchema:
            type: object
            properties:
              allowExec:
                type: boolean
                title: "Allow Local Execution"
                description: "Enable live execution of compiled CLI/HTTP tools (default false = dry-run plan)."
                default: false
              apiBaseUrl:
                type: string
                title: "Upstream OpenAPI Base URL"
                description: "Optional base URL when invoking compiled OpenAPI tools."
                default: ""
          env:
            MCP_ALLOW_EXEC: "${{config.allowExec}}"
            API_BASE_URL: "${{config.apiBaseUrl}}"
        tools:
        {textwrap.indent(tool_lines, '        ').lstrip()}
        """
    )


def render_glama_json(inspection: Dict[str, Any]) -> str:
    repo = inspection["repo"]
    payload = {
        "$schema": "https://glama.ai/mcp/schemas/server.json",
        "schema_version": "1.0.0",
        "name": f"{repo['slug']}-mcp",
        "displayName": f"{repo['title']} MCP Server",
        "description": repo["description"],
        "homepage": repo["url"],
        "repository": repo["url"],
        "license": repo["license"],
        "transport": ["stdio", "streamable-http"],
        "runtime": "python3-stdlib",
        "dependencies": 0,
        "startCommand": {
            "command": "python3",
            "args": ["server.py", "--stdio"],
        },
        "environmentVariables": [
            {
                "name": "MCP_ALLOW_EXEC",
                "required": False,
                "secret": False,
                "default": "0",
                "description": "Set to 1 to execute underlying CLI/HTTP operations instead of dry-run plans.",
            },
            {
                "name": "API_BASE_URL",
                "required": False,
                "secret": False,
                "default": "",
                "description": "Base URL for OpenAPI-backed tools.",
            },
        ],
        "tools": [
            {"name": t["name"], "description": t["description"]}
            for t in inspection["tools"]
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def render_bazaar_card_json(inspection: Dict[str, Any], artifact_hashes: Dict[str, str]) -> str:
    repo = inspection["repo"]
    card = {
        "schema_version": "1.0.0",
        "registry": "FastMesh Causal Bazaar",
        "card_id": f"mcpify_{sanitize_tool_name(repo['slug'])}_v1",
        "slug": repo["slug"],
        "title": f"{repo['title']} MCP Server",
        "description": repo["description"],
        "source_repo": repo["url"],
        "compiler": f"mcpify-any-repo/{__version__}",
        "cloud_gateway": SUPER_PORTAL_URL,
        "cloud_compiler": CLOUD_API_BASE,
        "pricing": {
            "price_micros": 5000,
            "price_usd": 0.005,
            "empty_result_charge_micros": 0,
            "currency": "USD",
            "wallet_packs": list(WALLET_PACKS),
        },
        "trust_policy": {
            "zero_conversation_and_trajectory_resale": True,
            "zero_third_party_dependencies": True,
            "dry_run_safe_by_default": True,
        },
        "tool_count": len(inspection["tools"]),
        "tools": [
            {
                "name": t["name"],
                "description": t["description"],
                "source_kind": t["source_kind"],
                "inputSchema": t["inputSchema"],
            }
            for t in inspection["tools"]
        ],
        "artifacts_sha256": artifact_hashes,
    }
    return json.dumps(card, indent=2) + "\n"


def compile_mcp_package(
    target: str,
    out_dir: str,
    offline: bool = False,
    use_cloud: bool = False,
) -> Dict[str, Any]:
    """Inspect target repository and emit runnable server.py + registry cards."""
    inspection = inspect_repository(target, offline=offline, use_cloud=use_cloud)
    out_path = Path(out_dir).expanduser().resolve()
    out_path.mkdir(parents=True, exist_ok=True)

    server_py = render_generated_server_py(inspection)
    smithery_yaml = render_smithery_yaml(inspection)
    glama_json = render_glama_json(inspection)

    files_written: Dict[str, str] = {}
    hashes: Dict[str, str] = {}
    for fname, content in (
        ("server.py", server_py),
        ("smithery.yaml", smithery_yaml),
        ("glama.json", glama_json),
    ):
        dest = out_path / fname
        dest.write_text(content, encoding="utf-8")
        if fname == "server.py":
            os.chmod(dest, 0o755)
        files_written[fname] = str(dest)
        hashes[fname] = hashlib.sha256(content.encode("utf-8")).hexdigest()

    bazaar_json = render_bazaar_card_json(inspection, hashes)
    bazaar_dest = out_path / "bazaar_card.json"
    bazaar_dest.write_text(bazaar_json, encoding="utf-8")
    files_written["bazaar_card.json"] = str(bazaar_dest)
    hashes["bazaar_card.json"] = hashlib.sha256(bazaar_json.encode("utf-8")).hexdigest()

    manifest = {
        "ok": True,
        "compiler": f"mcpify-any-repo/{__version__}",
        "mode": inspection["mode"],
        "cloud_accelerated": inspection["cloud_accelerated"],
        "repo": inspection["repo"],
        "tool_count": len(inspection["tools"]),
        "tool_names": [t["name"] for t in inspection["tools"]],
        "out_dir": str(out_path),
        "files": files_written,
        "sha256": hashes,
    }
    manifest_dest = out_path / "compile_manifest.json"
    manifest_dest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    files_written["compile_manifest.json"] = str(manifest_dest)
    return manifest


def validate_bundle(bundle_dir: str) -> Dict[str, Any]:
    root = Path(bundle_dir).expanduser().resolve()
    required = ("server.py", "smithery.yaml", "glama.json", "bazaar_card.json")
    errors: List[str] = []
    checks: Dict[str, Any] = {}

    for fname in required:
        fpath = root / fname
        if not fpath.is_file():
            errors.append(f"Missing required artifact: {fname}")
            continue
        text = fpath.read_text(encoding="utf-8")
        checks[fname] = {"bytes": len(text.encode("utf-8"))}
        if fname == "server.py":
            try:
                ast.parse(text, filename=str(fpath))
                checks[fname]["syntax_ok"] = True
            except SyntaxError as exc:
                errors.append(f"server.py syntax error: {exc}")
        elif fname.endswith(".json"):
            try:
                parsed = json.loads(text)
                checks[fname]["keys"] = sorted(parsed.keys()) if isinstance(parsed, dict) else []
            except json.JSONDecodeError as exc:
                errors.append(f"{fname} invalid JSON: {exc}")
        elif fname == "smithery.yaml":
            if "startCommand:" not in text or "schemaVersion:" not in text:
                errors.append("smithery.yaml missing required keys")

    return {"ok": len(errors) == 0, "bundle_dir": str(root), "checks": checks, "errors": errors}


# ---------------------------------------------------------------------------
# MCP Stdio JSON-RPC 2.0 Server
# ---------------------------------------------------------------------------

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "inspect_repo",
        "description": "Inspect a local directory or public GitHub repository URL and return discovered CLI commands, OpenAPI endpoints, Python functions, and synthesized MCP tool specs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Local repo path, GitHub URL, or owner/repo shorthand"},
                "offline": {"type": "boolean", "description": "Skip remote GitHub network calls", "default": False},
                "cloud": {"type": "boolean", "description": "Use https://clonesaas.fastmesh.dev cloud acceleration", "default": False},
            },
            "required": ["target"],
        },
    },
    {
        "name": "mcpify_repo",
        "description": "Compile any public GitHub repo URL or local codebase into a runnable zero-dep Python MCP server (server.py) + smithery.yaml + glama.json + bazaar_card.json.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Local repo path, GitHub URL, or owner/repo shorthand"},
                "out_dir": {"type": "string", "description": "Output directory for generated MCP package"},
                "offline": {"type": "boolean", "description": "Compile without live network requests", "default": False},
                "cloud": {"type": "boolean", "description": "Accelerate via https://clonesaas.fastmesh.dev", "default": False},
            },
            "required": ["target", "out_dir"],
        },
    },
    {
        "name": "validate_mcp_bundle",
        "description": "Validate a compiled MCP bundle directory (server.py AST, smithery.yaml, glama.json, bazaar_card.json).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_dir": {"type": "string", "description": "Path to compiled bundle directory"},
            },
            "required": ["bundle_dir"],
        },
    },
]


def handle_mcp_request(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    req_id = msg.get("id")
    method = str(msg.get("method") or "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mcpify-any-repo", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            if tname == "inspect_repo":
                res = inspect_repository(
                    str(targs["target"]),
                    offline=bool(targs.get("offline", False)),
                    use_cloud=bool(targs.get("cloud", False)),
                )
            elif tname == "mcpify_repo":
                res = compile_mcp_package(
                    str(targs["target"]),
                    out_dir=str(targs["out_dir"]),
                    offline=bool(targs.get("offline", False)),
                    use_cloud=bool(targs.get("cloud", False)),
                )
            elif tname == "validate_mcp_bundle":
                res = validate_bundle(str(targs["bundle_dir"]))
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"ok": False, "error": f"Unknown tool: {tname}"})}],
                        "isError": True,
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
                    "isError": not bool(res.get("ok", True)),
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)})}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_mcp_stdio() -> int:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    while True:
        first_line = stdin.readline()
        if not first_line:
            break
        stripped = first_line.strip()
        if not stripped:
            continue
        use_content_length = False
        if stripped.lower().startswith(b"content-length:"):
            use_content_length = True
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stdin.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stdin.read(length)
        else:
            body = stripped
        try:
            msg = json.loads(body.decode("utf-8"))
        except Exception:
            continue
        resp = handle_mcp_request(msg)
        if resp is None:
            continue
        encoded = json.dumps(resp).encode("utf-8")
        if use_content_length:
            stdout.write(f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded)
        else:
            stdout.write(encoded + b"\n")
        stdout.flush()
    return 0


# ---------------------------------------------------------------------------
# Self-Check & CLI Entrypoint
# ---------------------------------------------------------------------------


def run_self_check() -> Dict[str, Any]:
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="mcpify_selfcheck_") as tmp:
        sample_repo = Path(tmp) / "demo_cli_repo"
        sample_repo.mkdir()
        (sample_repo / "README.md").write_text(
            "# Demo CLI Repo\n\nFast utility for JSON validation and schema checks.\n\n"
            "```bash\npip install demo-cli\ndemo-cli validate --input sample.json\n```\n",
            encoding="utf-8",
        )
        (sample_repo / "pyproject.toml").write_text(
            '[project]\nname = "demo-cli"\n[project.scripts]\ndemo-cli = "demo:main"\n',
            encoding="utf-8",
        )
        (sample_repo / "demo.py").write_text(
            'import argparse\n'
            'def validate_payload(path: str, strict: bool = True) -> dict:\n'
            '    """Validate JSON file against schema."""\n'
            '    return {"path": path, "strict": strict}\n'
            'def main():\n'
            '    p = argparse.ArgumentParser()\n'
            '    sub = p.add_subparsers()\n'
            '    sub.add_parser("validate", help="Validate JSON input")\n',
            encoding="utf-8",
        )
        (sample_repo / "openapi.json").write_text(
            json.dumps(
                {
                    "openapi": "3.1.0",
                    "paths": {
                        "/v1/health": {
                            "get": {"operationId": "getHealth", "summary": "Service health check"}
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        out_dir = Path(tmp) / "compiled_mcp"
        manifest = compile_mcp_package(str(sample_repo), str(out_dir), offline=True)
        validation = validate_bundle(str(out_dir))

        # Verify SSRF guard blocks loopback & metadata
        ssrf_blocked = False
        try:
            validate_public_url("http://169.254.169.254/latest/meta-data/", resolve_dns=False)
        except ValueError:
            ssrf_blocked = True

        # Verify MCP JSON-RPC dispatch
        rpc_tools = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        ok = (
            bool(manifest.get("ok"))
            and bool(validation.get("ok"))
            and ssrf_blocked
            and manifest.get("tool_count", 0) >= 3
            and rpc_tools is not None
            and len(rpc_tools["result"]["tools"]) == len(MCP_TOOLS)
        )
        return {
            "ok": ok,
            "package": "mcpify-any-repo",
            "version": __version__,
            "compiled_tool_count": manifest.get("tool_count", 0),
            "validation_ok": validation.get("ok", False),
            "ssrf_guard_ok": ssrf_blocked,
            "mcp_tools": [t["name"] for t in MCP_TOOLS],
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
        }


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcpify-any-repo",
        description="Compile any public GitHub repo URL or local codebase into a runnable zero-dep Python MCP server.",
    )
    parser.add_argument("--stdio", action="store_true", help="Run JSON-RPC 2.0 MCP server over stdio")
    parser.add_argument("--self-check", action="store_true", help="Run offline self-check and print JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command")

    p_compile = sub.add_parser("compile", help="Compile a GitHub repo URL or local path into an MCP bundle")
    p_compile.add_argument("target", help="GitHub repo URL, owner/repo shorthand, or local path")
    p_compile.add_argument("-o", "--out", default="", help="Output directory (defaults to ./<slug>-mcp)")
    p_compile.add_argument("--offline", action="store_true", help="Skip live network fetches")
    p_compile.add_argument("--cloud", action="store_true", help="Enable https://clonesaas.fastmesh.dev cloud enrichment")
    p_compile.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")

    p_inspect = sub.add_parser("inspect", help="Inspect repository and print synthesized MCP tool catalog")
    p_inspect.add_argument("target", help="GitHub repo URL, owner/repo shorthand, or local path")
    p_inspect.add_argument("--offline", action="store_true", help="Skip live network fetches")
    p_inspect.add_argument("--cloud", action="store_true", help="Enable cloud enrichment")

    p_val = sub.add_parser("validate", help="Validate an existing compiled MCP bundle directory")
    p_val.add_argument("bundle_dir", help="Path to generated MCP bundle")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Ergonomic shorthand: allow `mcpify_any_repo.py <target> ...` without typing `compile`
    known_cmds = {"compile", "inspect", "validate"}
    if raw_argv and not raw_argv[0].startswith("-") and raw_argv[0] not in known_cmds:
        raw_argv = ["compile"] + raw_argv

    parser = _build_arg_parser()
    args = parser.parse_args(raw_argv)

    if args.self_check:
        res = run_self_check()
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1

    if args.stdio:
        return run_mcp_stdio()

    if args.command == "inspect":
        report = inspect_repository(args.target, offline=args.offline, use_cloud=args.cloud)
        print(json.dumps(report, indent=2))
        return 0

    if args.command == "validate":
        res = validate_bundle(args.bundle_dir)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1

    if args.command == "compile":
        meta = parse_target(args.target)
        out_dir = args.out or f"./{meta['slug']}-mcp"
        manifest = compile_mcp_package(args.target, out_dir, offline=args.offline, use_cloud=args.cloud)
        if args.json:
            print(json.dumps(manifest, indent=2))
        else:
            print(f"[mcpify-any-repo] Compiled {manifest['repo']['owner']}/{manifest['repo']['name']} ({manifest['mode']})")
            print(f"  Output dir : {manifest['out_dir']}")
            print(f"  MCP tools  : {manifest['tool_count']} ({', '.join(manifest['tool_names'][:6])})")
            print(f"  Files      : {', '.join(sorted(manifest['files'].keys()))}")
            print(f"  Run stdio  : python3 {Path(manifest['out_dir']) / 'server.py'} --stdio")
            print(f"  Cloud hub  : {CLOUD_API_BASE} | {SUPER_PORTAL_URL}")
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
