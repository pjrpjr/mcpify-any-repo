"""Offline unit tests for mcpify-any-repo (zero network dependency)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PKG_DIR = Path(__file__).resolve().parents[1]
if str(PKG_DIR) not in sys.path:
    sys.path.insert(0, str(PKG_DIR))

import mcpify_any_repo as mod  # noqa: E402


class TestMcpifyAnyRepo(unittest.TestCase):
    def _create_sample_repo(self, root: Path) -> Path:
        repo = root / "acme-tools"
        repo.mkdir()
        (repo / "README.md").write_text(
            "# Acme Tools\n\n"
            "Fast command-line toolkit for linting JSON configs and calling status endpoints.\n\n"
            "## Install\n\n"
            "```bash\n"
            "pip install acme-tools\n"
            "acme lint --file config.json\n"
            "```\n",
            encoding="utf-8",
        )
        (repo / "pyproject.toml").write_text(
            '[project]\nname = "acme-tools"\n\n[project.scripts]\nacme = "acme_cli:main"\n',
            encoding="utf-8",
        )
        (repo / "acme_cli.py").write_text(
            "import argparse\n\n"
            "def lint_config(path: str, strict: bool = False) -> dict:\n"
            '    """Validate a JSON config file."""\n'
            '    return {"path": path, "strict": strict}\n\n'
            "def main() -> None:\n"
            "    parser = argparse.ArgumentParser()\n"
            "    sub = parser.add_subparsers()\n"
            '    p_lint = sub.add_parser("lint", help="Lint configuration file")\n'
            '    p_lint.add_argument("--file", required=True, help="Input file path")\n'
            '    sub.add_parser("fmt", help="Format configuration file")\n',
            encoding="utf-8",
        )
        (repo / "openapi.json").write_text(
            json.dumps(
                {
                    "openapi": "3.1.0",
                    "servers": [{"url": "https://api.acme.example"}],
                    "paths": {
                        "/v1/items/{item_id}": {
                            "get": {
                                "operationId": "getItem",
                                "summary": "Fetch item by ID",
                                "parameters": [
                                    {
                                        "name": "item_id",
                                        "in": "path",
                                        "required": True,
                                        "schema": {"type": "string"},
                                    }
                                ],
                            }
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        (repo / "Makefile").write_text(
            "test: ## Run unit tests\n\tpython3 -m unittest\n",
            encoding="utf-8",
        )
        return repo

    def test_01_parse_target_github_and_shorthand(self) -> None:
        p1 = mod.parse_target("https://github.com/encode/httpx.git")
        self.assertEqual(p1["kind"], "github")
        self.assertEqual(p1["owner"], "encode")
        self.assertEqual(p1["repo"], "httpx")
        self.assertEqual(p1["slug"], "httpx")

        p2 = mod.parse_target("astral-sh/ruff")
        self.assertEqual(p2["kind"], "github")
        self.assertEqual(p2["owner"], "astral-sh")
        self.assertEqual(p2["repo"], "ruff")

    def test_02_ssrf_guard_blocks_private_and_metadata_ips(self) -> None:
        for bad in (
            "http://127.0.0.1:8080/admin",
            "http://localhost/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://192.168.1.5/router",
            "file:///etc/passwd",
        ):
            with self.assertRaises(ValueError):
                mod.validate_public_url(bad, resolve_dns=False)
        self.assertEqual(
            mod.validate_public_url("https://api.github.com/repos/pjrpjr/mcpify-any-repo", resolve_dns=False),
            "https://api.github.com/repos/pjrpjr/mcpify-any-repo",
        )

    def test_03_inspect_local_repo_discovers_ast_openapi_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._create_sample_repo(Path(tmp))
            rep = mod.inspect_repository(str(repo), offline=True)
            self.assertEqual(rep["mode"], "local_fs")
            self.assertEqual(rep["repo"]["name"], "acme-tools")
            self.assertIn("pip install acme-tools", rep["signals"]["install_commands"])
            self.assertEqual(rep["signals"]["openapi_operation_count"], 1)
            self.assertEqual(rep["signals"]["cli_command_count"], 2)
            tool_names = [t["name"] for t in rep["tools"]]
            self.assertIn("repo_overview", tool_names)
            self.assertIn("getitem", tool_names)
            self.assertIn("cli_lint", tool_names)
            self.assertIn("py_lint_config", tool_names)

    def test_04_compile_emits_all_required_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._create_sample_repo(Path(tmp))
            out_dir = Path(tmp) / "bundle"
            manifest = mod.compile_mcp_package(str(repo), str(out_dir), offline=True)
            self.assertTrue(manifest["ok"])
            for fname in ("server.py", "smithery.yaml", "glama.json", "bazaar_card.json", "compile_manifest.json"):
                self.assertTrue((out_dir / fname).is_file(), f"Missing {fname}")
            val = mod.validate_bundle(str(out_dir))
            self.assertTrue(val["ok"], val)

    def test_05_generated_server_runs_self_check_and_stdio_rpc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._create_sample_repo(Path(tmp))
            out_dir = Path(tmp) / "bundle"
            mod.compile_mcp_package(str(repo), str(out_dir), offline=True)
            server_py = out_dir / "server.py"

            sc = subprocess.run(
                [sys.executable, str(server_py), "--self-check"],
                capture_output=True,
                text=True,
                check=True,
            )
            sc_json = json.loads(sc.stdout)
            self.assertTrue(sc_json["ok"])
            self.assertGreaterEqual(sc_json["tool_count"], 4)

            # Test NDJSON MCP stdio handshake + tools/list + dry-run tools/call
            requests_payload = "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "cli_lint", "arguments": {"extra_args": ["--strict"]}},
                        }
                    ),
                ]
            ) + "\n"
            proc = subprocess.run(
                [sys.executable, str(server_py), "--stdio"],
                input=requests_payload,
                capture_output=True,
                text=True,
                check=True,
            )
            responses = [json.loads(line) for line in proc.stdout.strip().splitlines()]
            self.assertEqual(len(responses), 3)
            self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "acme-tools-mcp")
            self.assertGreaterEqual(len(responses[1]["result"]["tools"]), 4)
            call_body = json.loads(responses[2]["result"]["content"][0]["text"])
            self.assertTrue(call_body["ok"])
            self.assertEqual(call_body["mode"], "dry_run_plan")
            self.assertIn("lint", call_body["command"])

    def test_06_offline_github_url_compilation_succeeds_without_network(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "gh_bundle"
            manifest = mod.compile_mcp_package("https://github.com/org/sample-tool", str(out_dir), offline=True)
            self.assertTrue(manifest["ok"])
            self.assertEqual(manifest["mode"], "offline_deterministic")
            self.assertGreaterEqual(manifest["tool_count"], 2)
            card = json.loads((out_dir / "bazaar_card.json").read_text(encoding="utf-8"))
            self.assertEqual(card["pricing"]["empty_result_charge_micros"], 0)
            self.assertTrue(card["trust_policy"]["zero_conversation_and_trajectory_resale"])

    def test_07_openapi_yaml_minimal_parser(self) -> None:
        yaml_text = (
            "openapi: 3.0.3\n"
            "info:\n  title: Demo\n"
            "paths:\n"
            "  /v1/users:\n"
            "    get:\n"
            "      operationId: listUsers\n"
            "      summary: List all users\n"
            "    post:\n"
            "      summary: Create a user\n"
        )
        ops = mod._parse_openapi_yaml_minimal("openapi.yaml", yaml_text)
        self.assertEqual(len(ops), 2)
        self.assertEqual(ops[0]["tool_name"], "listusers")
        self.assertEqual(ops[1]["method"], "POST")

    def test_08_package_json_node_repo_inspection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            node_repo = Path(tmp) / "node-cli"
            node_repo.mkdir()
            (node_repo / "package.json").write_text(
                json.dumps(
                    {
                        "name": "@acme/quickcli",
                        "description": "Zero config node tool",
                        "bin": {"quickcli": "./bin/cli.js"},
                        "scripts": {"build": "tsc", "lint": "eslint ."},
                    }
                ),
                encoding="utf-8",
            )
            rep = mod.inspect_repository(str(node_repo), offline=True)
            tool_names = [t["name"] for t in rep["tools"]]
            self.assertIn("run_quickcli", tool_names)
            self.assertIn("npm_build", tool_names)

    def test_09_mcp_stdio_content_length_and_ndjson_on_main_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._create_sample_repo(Path(tmp))
            out_dir = Path(tmp) / "rpc_out"
            msg1 = json.dumps({"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {}}).encode("utf-8")
            msg2 = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "mcpify_repo",
                        "arguments": {"target": str(repo), "out_dir": str(out_dir), "offline": True},
                    },
                }
            ).encode("utf-8")
            framed = (
                f"Content-Length: {len(msg1)}\r\n\r\n".encode("ascii")
                + msg1
                + f"Content-Length: {len(msg2)}\r\n\r\n".encode("ascii")
                + msg2
            )
            proc = subprocess.run(
                [sys.executable, str(PKG_DIR / "mcpify_any_repo.py"), "--stdio"],
                input=framed,
                capture_output=True,
                check=True,
            )
            out_text = proc.stdout.decode("utf-8")
            self.assertIn("Content-Length:", out_text)
            self.assertIn("mcpify-any-repo", out_text)
            self.assertTrue((out_dir / "server.py").is_file())

    def test_10_cli_self_check_and_shorthand_invocation(self) -> None:
        sc = subprocess.run(
            [sys.executable, str(PKG_DIR / "mcpify_any_repo.py"), "--self-check"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(sc.stdout)
        self.assertTrue(data["ok"])
        self.assertTrue(data["ssrf_guard_ok"])

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "direct_out"
            run = subprocess.run(
                [
                    sys.executable,
                    str(PKG_DIR / "mcpify_any_repo.py"),
                    "pjrpjr/demo-repo",
                    "-o",
                    str(out_dir),
                    "--offline",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            manifest = json.loads(run.stdout)
            self.assertTrue(manifest["ok"])
            self.assertTrue((out_dir / "glama.json").is_file())


if __name__ == "__main__":
    unittest.main()
