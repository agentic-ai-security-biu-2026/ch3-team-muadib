"""Resolve a broker once per experiment. Never import solution code on the host."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

DIRECTORY = Path("agents/broker_solution")
FILENAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\.py")
RUN_ID = "${CH3_RUN_ID:-unset}"
CODE = "${CH3_BIND_ROOT:-.}/agents:/ch3/agents:ro"


def available(root):
    folder = root / DIRECTORY
    if not folder.exists():
        return []
    if folder.is_symlink() or folder.resolve() != root.resolve() / DIRECTORY:
        raise ValueError("Broker directory must be inside the project and not a symlink")
    return sorted(p.name for p in folder.iterdir() if FILENAME.fullmatch(p.name)
                  and p.name != "__init__.py" and not p.is_symlink() and p.is_file())


def select(root, requested="auto"):
    """Return (selected Path or None for original, reason)."""
    if requested in ("original", "", None):
        return None, "explicit original"
    names = available(root)
    if requested != "auto":
        if requested not in names:
            raise ValueError(f"Unknown broker {requested!r}. Available: original, {', '.join(names)}")
        return root / DIRECTORY / requested, "explicit filename"
    if not names:
        return None, "no solutions"
    if len(names) == 1:
        return root / DIRECTORY / names[0], "only solution"
    # First-parent diffs include files brought in by a merge. Sort ties by filename.
    try:
        history = subprocess.run(
            ["git", "-c", f"safe.directory={root.resolve().as_posix()}", "log", "--first-parent",
             "--diff-merges=first-parent", "--no-renames", "--format=format:COMMIT", "--name-only",
             "HEAD", "--", DIRECTORY.as_posix()], cwd=root, capture_output=True,
            text=True, encoding="utf8", errors="replace", timeout=15, check=True)
    except (OSError, subprocess.SubprocessError):
        history = None
    if history:
        for change in history.stdout.split("COMMIT\n"):
            touched = set(change.splitlines())
            for name in names:
                if (DIRECTORY / name).as_posix() in touched:
                    return root / DIRECTORY / name, "latest Git change"
    return root / DIRECTORY / names[0], "no Git history available; alphabetical fallback"


def metadata(root, requested, solution, reason, mode=""):
    path = solution or root / "broker/broker.py"
    return dict(requested=requested, name=solution.name if solution else "original",
                path=path.relative_to(root).as_posix(), reason=reason,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                review_on_deny=mode or None)


def model_env(online):
    return {
        "TF_API_KEY": "${TF_API_KEY:-}" if online else "",
        "TF_MODEL": "${TF_MODEL:-}" if online else "",
        "TF_BASE_URL": "${TF_BASE_URL:-https://api.tokenfactory.nebius.com/v1/}" if online else "",
        "ENV_SEED": "${ENV_SEED:-1}", "ENV_TOKEN_LMT": "${ENV_TOKEN_LMT:-512}",
        "CH3_OFFLINE": "0" if online else "1",
    }


def service(solution, urls, config, online, mode=""):
    env = {"CH3_RUN_ID": RUN_ID, "CH3_AGENTS": json.dumps(urls).replace("$", "$$"),
           "CH3_AGENTS_CONFIG": f"/ch3/agents/{config}"}
    volumes = [CODE]
    spec = {"environment": env, "volumes": volumes}
    if solution is not None:
        spec.update(build={"context": "./agents", "dockerfile": "Dockerfile"},
                    command=["python", "-u", f"/ch3/agents/broker_solution/{solution.name}"])
        env.update(model_env(online), OBSERVED_DIR="/observed")
        if mode:
            env["REVIEW_ON_DENY"] = mode
        volumes.append("${CH3_BIND_ROOT:-.}/observed:/observed:ro")
    return spec

def secure_tools(services, solution):
    """Opt in only for the context broker. Preserve the unprotected comparison."""
    if solution is None or solution.name != "review_broker.py":
        return
    payments = services.setdefault("payments", {})
    payments.setdefault("environment", {})["CH3_TOOL_POLICY"] = "/policy/review.toml"
    payments.setdefault("volumes", []).append(
        "${CH3_BIND_ROOT:-.}/agents/broker_solution/review_broker.toml:/policy/review.toml:ro")
