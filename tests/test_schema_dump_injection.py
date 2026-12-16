#!/usr/bin/env python3
"""Security properties for the MySQL schema dump composite action.

The Actions runner inserts ${{ }} expression results into a composite
action's run script as raw text, writes that file, and executes it with
bash --noprofile --norc -e -o pipefail. Values passed through the step
env block stay in the process environment and are not pasted into the
script. These tests drive action.yaml through that path.
"""

import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION_PATH = ROOT / "action.yaml"
EXPRESSION = re.compile(r"\$\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")

# Obvious placeholders. These are not credentials.
PASSWORD = "placeholder-db-password"
TOKEN = "placeholder-github-token"

BENIGN_INPUTS = {
    "hostname": "127.0.0.1",
    "username": "schema_user",
    "password": PASSWORD,
    "database": "appdb",
    "file": "schema.sql",
}

INJECTED_FIELDS = ("hostname", "username", "password", "database", "file")

SCHEMA_SENTINEL = "CREATE TABLE schema_dump_sentinel (id INT);"


def load_action():
    with ACTION_PATH.open(encoding="utf-8") as handle:
        document = yaml.safe_load(handle)
    if not isinstance(document, dict):
        raise AssertionError("action.yaml did not parse as a mapping")
    return document


def run_steps(document):
    runs = document.get("runs") or {}
    steps = runs.get("steps") or []
    return [step for step in steps if isinstance(step, dict) and "run" in step]


def expand_expressions(text, inputs, env, contexts):
    def replace(match):
        expression = match.group(1)
        if expression.startswith("inputs."):
            return str(inputs.get(expression.split(".", 1)[1], ""))
        if expression.startswith("env."):
            return str(env.get(expression.split(".", 1)[1], ""))
        if expression in contexts:
            return contexts[expression]
        return match.group(0)

    return EXPRESSION.sub(replace, text)


def step_environment(step, inputs, contexts):
    environment = {}
    raw_env = step.get("env") or {}
    if not isinstance(raw_env, dict):
        raise AssertionError("step env must be a mapping")
    for key, value in raw_env.items():
        rendered = "" if value is None else str(value)
        environment[str(key)] = expand_expressions(rendered, inputs, environment, contexts)
    return environment


def bash_command(shell, script_path):
    # actions/runner ScriptHandlerHelpers default arguments for shell: bash.
    if shell in (None, "", "bash"):
        return [
            "bash",
            "--noprofile",
            "--norc",
            "-e",
            "-o",
            "pipefail",
            str(script_path),
        ]
    return [shell, str(script_path)]


def execute_action(inputs, work, stub_dir, runner_temp):
    document = load_action()
    steps = run_steps(document)
    if not steps:
        raise AssertionError("action.yaml has no run steps")

    contexts = {
        "github.action_path": str(ROOT),
        "github.workspace": str(work),
        "runner.temp": str(runner_temp),
        "github.token": TOKEN,
    }
    results = []
    for step in steps:
        environment = step_environment(step, inputs, contexts)
        script = step.get("run")
        if not isinstance(script, str):
            raise AssertionError("run step is missing a script")
        expanded = expand_expressions(script, inputs, environment, contexts)
        script_path = work / "generated-step.sh"
        script_path.write_text(expanded, encoding="utf-8")

        process_env = os.environ.copy()
        process_env.update(environment)
        process_env["PATH"] = str(stub_dir) + os.pathsep + process_env.get("PATH", "")
        process_env["RUNNER_TEMP"] = str(runner_temp)
        process_env["GITHUB_WORKSPACE"] = str(work)
        process_env["GITHUB_ACTION_PATH"] = str(ROOT)
        process_env["GITHUB_TOKEN"] = TOKEN

        completed = subprocess.run(
            bash_command(step.get("shell"), script_path),
            cwd=work,
            env=process_env,
            text=True,
            capture_output=True,
            check=False,
        )
        results.append(completed)
    return results


def write_mysqldump_stub(stub_dir):
    stub = stub_dir / "mysqldump"
    stub.write_text(
        "#!/bin/bash\nprintf '%s\\n' '" + SCHEMA_SENTINEL + "'\nexit 0\n",
        encoding="utf-8",
    )
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class SchemaDumpInjectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.work = root / "work"
        self.work.mkdir()
        self.runner_temp = root / "runner-temp"
        self.runner_temp.mkdir()
        self.stub_dir = root / "bin"
        self.stub_dir.mkdir()
        write_mysqldump_stub(self.stub_dir)

    def tearDown(self):
        self.temp.cleanup()

    def run_with(self, inputs):
        return execute_action(inputs, self.work, self.stub_dir, self.runner_temp)

    def test_action_has_a_run_step(self):
        self.assertTrue(run_steps(load_action()))

    def test_benign_inputs_write_schema_dump(self):
        inputs = dict(BENIGN_INPUTS)
        results = self.run_with(inputs)
        dump = self.work / inputs["file"]
        details = "\n".join(result.stderr for result in results)
        self.assertTrue(dump.is_file(), details)
        self.assertIn(SCHEMA_SENTINEL, dump.read_text(encoding="utf-8"))

    def test_metacharacters_in_every_input_are_not_executed(self):
        payloads = {
            "semicolon": 'legit; touch "{marker}"; :',
            "substitution": '$(touch "{marker}")',
            "backtick": '`touch "{marker}"`',
            "newline": 'legit\ntouch "{marker}"\n',
        }
        for field in INJECTED_FIELDS:
            for style, template in payloads.items():
                with self.subTest(field=field, style=style):
                    marker = self.work / f"marker-{field}-{style}"
                    if marker.exists():
                        marker.unlink()
                    inputs = dict(BENIGN_INPUTS)
                    inputs[field] = template.format(marker=marker)
                    self.run_with(inputs)
                    self.assertFalse(
                        marker.exists(),
                        f"{field} value using {style} ran as a shell command",
                    )

    def test_injected_input_cannot_capture_password_or_step_environment(self):
        # cat of the generated script plus printenv. Either one reveals the
        # connection password when the runner has already pasted it into the
        # script, or when a step env value is readable because the payload ran.
        template = 'x; {{ cat "$0"; printenv; }} > "{exfil}"; :'
        for field in INJECTED_FIELDS:
            with self.subTest(field=field):
                exfil = self.work / f"captured-{field}.txt"
                if exfil.exists():
                    exfil.unlink()
                inputs = dict(BENIGN_INPUTS)
                inputs[field] = template.format(exfil=exfil)
                self.run_with(inputs)
                captured = exfil.read_text(encoding="utf-8") if exfil.exists() else ""
                self.assertNotIn(PASSWORD, captured)
                self.assertNotIn(TOKEN, captured)


if __name__ == "__main__":
    unittest.main()
