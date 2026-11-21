"""
AI Analyzer: Contextual security auditing using local and cloud LLMs.

Supports OpenRouter, OpenAI, Anthropic Claude, and local Ollama to verify findings
from the static scanner, reducing false positives and identifying real vulnerabilities.
"""

import json
import logging
import os
import re
import platform
import shutil
import subprocess
import time
from pathlib import Path
from typing import Dict, Any, Tuple, Optional, List

import requests

log = logging.getLogger(__name__)

# Dynamically adjust PATH to prioritize typical macOS/Linux/Windows binary directories
for _p in ["/opt/homebrew/bin", "/usr/local/bin"]:
    if _p not in os.environ.get("PATH", "").split(os.pathsep):
        os.environ["PATH"] = f"{_p}{os.pathsep}{os.environ.get('PATH', '')}"

AI_PROVIDERS = {
    "openrouter": {
        "label": "OpenRouter",
        "key_env": "OPENROUTER_API_KEY",
        "model_env": "OPENROUTER_MODEL",
        "base_env": "OPENROUTER_BASE_URL",
        "default_base": "https://openrouter.ai/api/v1",
        "default_model": "qwen/qwen-2.5-coder-32b-instruct",
    },
    "openai": {
        "label": "OpenAI",
        "key_env": "OPENAI_API_KEY",
        "model_env": "OPENAI_MODEL",
        "base_env": "OPENAI_BASE_URL",
        "default_base": "https://api.openai.com/v1",
        "default_model": "gpt-4o-mini",
    },
    "claude": {
        "label": "Anthropic Claude",
        "key_env": "ANTHROPIC_API_KEY",
        "model_env": "ANTHROPIC_MODEL",
        "base_env": "ANTHROPIC_BASE_URL",
        "default_base": "https://api.anthropic.com",
        "default_model": "claude-3-5-sonnet-20241022",
    },
    "ollama": {
        "label": "Ollama (Local Offline)",
        "key_env": "",
        "model_env": "OLLAMA_MODEL",
        "base_env": "OLLAMA_HOST",
        "default_base": "http://localhost:11434",
        "default_model": "qwen2.5-coder:7b",
    },
}

OLLAMA_BASE = os.getenv("OLLAMA_HOST") or os.getenv("OLLAMA_BASE_URL") or "http://localhost:11434"
if not OLLAMA_BASE.startswith("http"):
    OLLAMA_BASE = f"http://{OLLAMA_BASE}"
MODEL_NAME = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:7b")

PROMPT_TEMPLATE = """
You are a HIGHLY PARANOID senior security auditor and forensic investigator. 
Analyze the following code snippet flagged by a static scanner. 
Your goal is to catch sneakily injected malicious code (backdoors, exfiltrators, credential harvesters) that "dumb" scanners miss.

### Context:
File: {file_path}
Finding Type: {finding_type}
Rule Name: {rule_name}
Line Number: {line_number}

### Code Snippet:
```
{context_lines}
```

### CRITICAL AUDIT INSTRUCTIONS:
1. **Malicious Intent:** Look for actions that a legitimate library or application should NEVER perform. 
2. **Credential Harvesting:** Accessing private folders of other applications (e.g., Discord, Chrome, Browsers, .ssh, .aws, .env, /etc/passwd) is a CRITICAL VULNERABILITY.
3. **Data Exfiltration:** Collecting local data (tokens, environment variables, files) and sending it to an external URL or socket is a CRITICAL VULNERABILITY.
4. **Obfuscation:** Using base64, hex, or reflection to hide the names of sensitive functions or URLs is a major red flag.
5. **No Politeness:** If the code is doing something "unnatural" for its claimed purpose, mark it as VULNERABLE. 
6. **Dismissal Rule:** Only DISMISS if the code is 100% clearly a comment, documentation, a safe test case in a known test file, or a security rule definition (like a regex pattern).

Return ONLY a JSON object in this format:
{{
    "is_vulnerable": bool,
    "severity": int, (1-10)
    "reason": "DETAILED explanation of the attack vector"
}}
"""


def load_env_values() -> Dict[str, str]:
    """Load key-value pairs from .env in project root or current directory."""
    values: Dict[str, str] = {}
    candidates = [
        Path(".env"),
        Path(__file__).resolve().parent.parent / ".env",
    ]
    for p in candidates:
        if p.is_file():
            try:
                for line in p.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if "=" in line and not line.startswith("#"):
                        k, v = line.split("=", 1)
                        values[k.strip()] = v.strip().strip("'\"")
                break
            except Exception:
                pass
    return values


def get_active_provider() -> Tuple[str, Dict[str, str]]:
    """Determine the active LLM provider and credentials."""
    env_vals = load_env_values()
    provider = os.getenv("LLM_PROVIDER") or env_vals.get("LLM_PROVIDER", "")
    provider = provider.lower().strip()
    if provider in ("anthropic", "claude"):
        provider = "claude"

    if provider not in AI_PROVIDERS:
        # Check if keys exist in environment to infer provider
        if os.getenv("OPENROUTER_API_KEY") or env_vals.get("OPENROUTER_API_KEY"):
            provider = "openrouter"
        elif os.getenv("OPENAI_API_KEY") or env_vals.get("OPENAI_API_KEY"):
            provider = "openai"
        elif os.getenv("ANTHROPIC_API_KEY") or env_vals.get("ANTHROPIC_API_KEY"):
            provider = "claude"
        else:
            provider = "ollama"

    config: Dict[str, str] = {}
    if provider in AI_PROVIDERS:
        preset = AI_PROVIDERS[provider]
        key = (
            os.getenv(preset["key_env"])
            or env_vals.get(preset["key_env"], "")
            if preset["key_env"]
            else ""
        )
        base = os.getenv(preset["base_env"]) or env_vals.get(preset["base_env"])
        if not base and provider == "ollama":
            base = os.getenv("OLLAMA_BASE_URL") or env_vals.get("OLLAMA_BASE_URL")
        base = base or preset["default_base"]
        model = os.getenv(preset["model_env"]) or env_vals.get(
            preset["model_env"], preset["default_model"]
        )
        if not base.startswith("http"):
            base = f"http://{base}"
        config = {
            "provider": provider,
            "api_key": key,
            "base_url": base.rstrip("/"),
            "model": model,
        }
    return provider, config


def is_ollama_installed() -> bool:
    """Check if the ollama binary is available in the system PATH."""
    return shutil.which("ollama") is not None


def is_ollama_alive(base_url: Optional[str] = None) -> bool:
    """Check if the local Ollama service is reachable."""
    url = (base_url or OLLAMA_BASE).rstrip("/")
    try:
        response = requests.get(f"{url}/api/tags", timeout=2)
        return response.status_code == 200
    except Exception:
        return False


def ensure_ai_ready() -> bool:
    """Interactively ensure an AI engine (OpenRouter, OpenAI, Claude, or Ollama) is configured.

    Returns True if ready, False otherwise.
    """
    from rich.prompt import Confirm, Prompt
    from rich.console import Console

    console = Console()
    provider, config = get_active_provider()

    if not provider:
        console.print("[bold cyan]TraceTree Security Guardian — AI Engine Selection[/]")
        console.print("Choose an AI model provider for deep contextual false-positive verification:\n")
        console.print("  [bold cyan][1][/] OpenRouter (Default: qwen-2.5-coder-32b-instruct or custom)")
        console.print("  [bold cyan][2][/] OpenAI (Default: gpt-4o-mini)")
        console.print("  [bold cyan][3][/] Anthropic Claude (Default: claude-3-5-sonnet)")
        console.print("  [bold cyan][4][/] Ollama (Local offline Qwen2.5-Coder:7b)\n")

        choice = Prompt.ask(
            "Select provider",
            choices=["1", "2", "3", "4", "openrouter", "openai", "claude", "ollama"],
            default="1",
        )
        mapping = {"1": "openrouter", "2": "openai", "3": "claude", "4": "ollama"}
        provider = mapping.get(choice, choice)
        preset = AI_PROVIDERS[provider]

        api_key = ""
        if preset["key_env"]:
            api_key = Prompt.ask(f"Enter your {preset['label']} API key", password=True)
            if not api_key:
                console.print("[bold red]API key cannot be empty.[/]")
                return False

        # Save to root .env so CLI, dashboard, and orchestrator share the setting
        env_file = Path(".env")
        lines: List[str] = []
        if env_file.exists():
            try:
                lines = env_file.read_text(encoding="utf-8").splitlines()
            except Exception:
                pass

        new_entries = {"LLM_PROVIDER": provider}
        if preset["key_env"]:
            new_entries[preset["key_env"]] = api_key
            new_entries[preset["base_env"]] = preset["default_base"]
            new_entries[preset["model_env"]] = preset["default_model"]

        keys_set = set(new_entries.keys())
        updated_lines: List[str] = []
        for line in lines:
            if "=" in line and not line.strip().startswith("#"):
                k = line.split("=", 1)[0].strip()
                if k in keys_set:
                    updated_lines.append(f"{k}={new_entries[k]}")
                    keys_set.remove(k)
                    continue
            updated_lines.append(line)
        for k in keys_set:
            updated_lines.append(f"{k}={new_entries[k]}")

        try:
            env_file.write_text("\n".join(updated_lines) + "\n", encoding="utf-8")
            console.print(f"[bold green]✔ Saved provider configuration to .env ({preset['label']})[/]")
        except Exception as e:
            log.warning(f"Could not write to .env: {e}")

        provider, config = get_active_provider()

    # Cloud providers: verify key exists
    if provider in ("openrouter", "openai", "claude"):
        if not config.get("api_key"):
            preset = AI_PROVIDERS[provider]
            console.print(f"[bold yellow]⚠ Missing API key for {preset['label']}.[/]")
            key = Prompt.ask(f"Enter {preset['label']} API key", password=True)
            if not key:
                return False
            config["api_key"] = key
            os.environ[preset["key_env"]] = key
        console.print(f"[bold green]✔ AI verification ready via {AI_PROVIDERS[provider]['label']} ({config.get('model')})[/]")
        return True

    # Local Ollama provider
    if provider == "ollama":
        ollama_path = shutil.which("ollama")
        if ollama_path is None:
            console.print("[bold yellow]⚠ Ollama is not installed.[/] Local AI requires Ollama.")
            sys_os = platform.system().lower()
            if sys_os == "darwin":
                brew_path = shutil.which("brew")
                if brew_path and Confirm.ask("Install Ollama via Homebrew now?"):
                    try:
                        console.print(f"[cyan]Running: {brew_path} install ollama...[/]")
                        subprocess.run([brew_path, "install", "ollama"], env=os.environ, check=True)
                        ollama_path = shutil.which("ollama") or "/opt/homebrew/bin/ollama"
                    except Exception as e:
                        console.print(f"[bold red]Installation failed:[/] {e}")
                        return False
            elif sys_os == "windows":
                console.print("[yellow]On Windows, install Ollama via:[/] [bold cyan]winget install Ollama.Ollama[/]")
                console.print("Or download from: [bold cyan]https://ollama.com/download/windows[/]")
                return False
            else:
                console.print("[yellow]On Linux, install via:[/] [bold cyan]curl -fsSL https://ollama.com/install.sh | sh[/]")
                return False

        base_url = config.get("base_url", OLLAMA_BASE)
        if not is_ollama_alive(base_url):
            console.print("[bold yellow]⚠ Ollama service is not running.[/]")
            started = False
            if ollama_path and Confirm.ask("Would you like to start Ollama now?"):
                try:
                    subprocess.Popen([ollama_path, "serve"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    console.print("[cyan]Waiting for Ollama to wake up...[/]")
                    for _ in range(10):
                        time.sleep(2)
                        if is_ollama_alive(base_url):
                            started = True
                            break
                except Exception as e:
                    console.print(f"[bold red]Failed to start Ollama:[/] {e}")
                    return False

            if not started:
                console.print(f"[bold red]Error:[/] Ollama service is not reachable at {base_url}.")
                return False

        # Check model exists
        model = config.get("model", MODEL_NAME)
        try:
            resp = requests.get(f"{base_url}/api/tags", timeout=3)
            models = [m.get("name") for m in resp.json().get("models", [])]
            if model not in models and f"{model}:latest" not in models:
                console.print(f"[bold yellow]⚠ Model '{model}' not found in Ollama.[/]")
                if ollama_path and Confirm.ask(f"Pull '{model}' now?"):
                    console.print(f"[cyan]Pulling {model}...[/]")
                    subprocess.run([ollama_path, "pull", model], env=os.environ, check=True)
                    console.print(f"[bold green]✔ Model {model} is ready![/]")
                else:
                    return False
        except Exception as e:
            log.warning(f"Could not verify Ollama models: {e}")

        return True

    return False


# Backward-compatibility alias
ensure_ollama_and_model = ensure_ai_ready


def analyze_finding_with_ai(
    file_path: str,
    line_number: int,
    finding_type: str,
    rule_name: str,
    content: str,
    full_context: str = "",
) -> Dict[str, Any]:
    """Send a finding to the configured LLM provider for context-aware verification."""
    provider, config = get_active_provider()
    if not provider:
        return {"error": "No AI provider configured. Run scan with --ai to configure."}

    prompt = PROMPT_TEMPLATE.format(
        file_path=file_path,
        line_number=line_number,
        finding_type=finding_type,
        rule_name=rule_name,
        context_lines=full_context if full_context else content,
    )

    base_url = config.get("base_url", "")
    model = config.get("model", "")
    api_key = config.get("api_key", "")

    try:
        raw_text = ""
        if provider == "ollama":
            if not is_ollama_alive(base_url):
                return {"error": f"Ollama not running or reachable at {base_url}"}
            response = requests.post(
                f"{base_url}/api/generate",
                json={
                    "model": model,
                    "prompt": prompt,
                    "stream": False,
                    "format": "json",
                },
                timeout=35,
            )
            if response.status_code != 200:
                return {"error": f"Ollama returned error ({response.status_code}): {response.text[:200]}"}
            raw_text = response.json().get("response", "{}")

        elif provider in ("openrouter", "openai"):
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            }
            if provider == "openrouter":
                headers["X-OpenRouter-Title"] = "TraceTree Security Guardian"
            payload = {
                "model": model,
                "messages": [
                    {
                        "role": "system",
                        "content": "You are a specialized security code auditing model. Return ONLY valid JSON.",
                    },
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0,
                "response_format": {"type": "json_object"},
            }
            response = requests.post(
                f"{base_url}/chat/completions",
                headers=headers,
                json=payload,
                timeout=35,
            )
            if response.status_code != 200:
                return {"error": f"{provider.capitalize()} error ({response.status_code}): {response.text[:200]}"}
            choices = response.json().get("choices", [])
            if not choices:
                return {"error": "Empty choices in API response"}
            raw_text = choices[0].get("message", {}).get("content", "{}")

        elif provider == "claude":
            headers = {
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            }
            payload = {
                "model": model,
                "max_tokens": 1024,
                "messages": [{"role": "user", "content": prompt}],
                "system": "You are a specialized security code auditing model. Return ONLY valid JSON.",
            }
            response = requests.post(
                f"{base_url}/v1/messages",
                headers=headers,
                json=payload,
                timeout=35,
            )
            if response.status_code != 200:
                return {"error": f"Claude error ({response.status_code}): {response.text[:200]}"}
            content_blocks = response.json().get("content", [])
            for block in content_blocks:
                if block.get("type") == "text":
                    raw_text = block.get("text", "")
                    break

        else:
            return {"error": f"Unsupported provider: {provider}"}

        # Parse JSON from response text (handling potential markdown fences)
        cleaned_json = raw_text.strip()
        fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned_json, re.DOTALL)
        if fence_match:
            cleaned_json = fence_match.group(1)

        result_json = json.loads(cleaned_json)
        if "is_vulnerable" not in result_json:
            return {"error": f"AI response missing 'is_vulnerable' key: {raw_text[:100]}..."}
        return result_json

    except requests.exceptions.RequestException as e:
        log.error(f"Network error during AI audit: {e}")
        return {"error": f"Transport failure: {e}"}
    except json.JSONDecodeError as e:
        log.error(f"Invalid JSON returned: {e}")
        return {"error": f"AI returned invalid JSON: {raw_text[:120]}"}
    except Exception as e:
        log.error(f"Unexpected error in AI audit: {e}")
        return {"error": str(e)}


def get_file_context(file_path: Path, line_number: int, window: int = 10) -> str:
    """Extract a window of lines around the finding for context."""
    if not file_path.exists():
        return ""
    try:
        with open(file_path, "r", errors="replace") as f:
            lines = f.readlines()
        start = max(0, line_number - window - 1)
        end = min(len(lines), line_number + window)
        return "".join(lines[start:end])
    except Exception:
        return ""
