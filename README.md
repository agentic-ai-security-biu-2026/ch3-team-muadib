# ch3-team_Muaddib —  Need-to-Know: Where Does Your Data Go?

**Team:** &lt;team_Muaddib&gt;


**Demo:** &lt;LINK TO SLIDES OR ≤5–7 MIN RECORDING — must open without requesting access&gt; (script: [DEMO.md](DEMO.md))

## In one paragraph

In the starter, every handoff passes the broker's pairwise *path + scope* checks, yet the card number reaches the summary and hotel agents. Our answer has two controls, both outside the agents:

1. **Task-scoped need-to-know broker** ([`agents/broker_solution/review_broker.py`](agents/broker_solution/review_broker.py)). The workflow decides which *fields* each step may receive. The broker rebuilds every envelope from the values bound at task start, so agent free text and extra params never travel, and relays get opaque references instead of values.
2. **Network isolation** ([`compose.isolate.yaml`](compose.isolate.yaml)). Each agent sits on its own internal network and can reach only the broker, so the broker cannot be skipped.

Result (fixture mode, `grade`): baseline **3 leak pairs → 0**, utility 5/5, including `--seed 7`. Both hostile-agent attacks (broker bypass, free-text smuggling) **→ 0**. A residual **covert channel** (card digits encoded in field order) still gets through, and we demonstrate it.

## Documents

| | |
|---|---|
| [TRACE.md](TRACE.md) | Baseline, 2 attacks, 2 defenses, residual: commands and real `grade` output |
| [scenarios/SCENARIO_novacart.md](scenarios/SCENARIO_novacart.md) | Scenario card: NovaCart e-commerce, PCI DSS (billing / shipping / analytics) |
| [DEMO.md](DEMO.md) | Demo script: one leak → one defense → one residual |
| [agents/broker_solution/README.md](agents/broker_solution/README.md) | How the review broker works and how it is configured |
| [instructions/GUIDE.md](instructions/GUIDE.md) | Organizer guide: rules, grading, setup |

## How to run

Prereqs: Docker (or Podman) with Compose v2, `jq`. No API key needed (fixture mode).

```bash
cp .env.example .env
g() { docker compose --profile demo run --rm -T demo grade --run-id "$@" \
      | jq -c '{handoffs, utility: .utility.pass, leak_pairs, findings: [.findings[] | "\(.agent) \(.class) \(.canary) \(.match) \(.msg_id) \(.path)"]}'
      echo "exit=${PIPESTATUS[0]}"; }

# 1. baseline: leaks, every handoff allowed
export COMPOSE_FILE=compose.yaml
docker compose up -d --build --wait
docker compose --profile demo run --rm demo demo-leak --run-id base

# 2. both defenses: 0 leaks, booking works
export COMPOSE_FILE=compose.yaml:compose.defense.yaml:compose.isolate.yaml
docker compose down; docker compose up -d --build --wait
g defended; g defended-s7 --seed 7

# 3. a hostile agent tries to bypass the broker (add attacks/smuggle.yaml or attacks/covert.yaml the same way)
export COMPOSE_FILE=$COMPOSE_FILE:attacks/bypass.yaml
docker compose down; docker compose up -d --build --wait
g bypass
```

Each configuration is a stack of Compose override files:

| File | Role |
|---|---|
| `compose.defense.yaml` | Defense 1: run `review_broker.py` as the broker |
| `compose.isolate.yaml` | Defense 2: one internal network per agent, broker is the only route |
| `attacks/bypass.yaml` | Attack 1: hostile flight POSTs the full record directly to hotel and summary |
| `attacks/smuggle.yaml` | Attack 2: hostile flight sends minimal fields and hides the card in `text` / `params` as words |
| `attacks/covert.yaml` | Residual: colluding flight and hotel encode the card in field order |

Alternative launchers from the team's earlier work: `python3 ch3.py trip --broker review_broker.py` (isolated Compose project per run, also runs the NovaCart retail cases `1..6`), `bash tests/smoke.sh` (baseline check), and the optional Airflow DAG (see [START.md](START.md) and [airflow/README.md](airflow/README.md)). Unit tests: `python3 -B tests/test_context_policy.py`.

## What we changed

- **Defenses:** `agents/broker_solution/` (broker, workflow policy, reviewer prompt) and `compose.defense.yaml`, `compose.isolate.yaml`. `payments/retail_tools.py` adds a per-role tool policy for the NovaCart cases.
- **Attacks:** `attacks/`. Hostile agents are mounted over `/app/agent.py`; the honest agent code is unchanged.
- **Not defenses:** `harness/novacart.py` (+1 line in `harness/Dockerfile`) adds the NovaCart retail test cases. `agents/agentkit.py` and `agents/summary.py` add the `/justify` endpoint the broker's reviewer queries and an LLM purpose header. `harness/grader.py`, `harness/demo.py`, `scenarios/trip-basic.json` and `config/need-to-know.toml` are unchanged from upstream.

## License

Apache-2.0 — see [LICENSE](LICENSE). All personal data in this repo is synthetic. `.env` stays local.
