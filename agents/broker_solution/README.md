# Broker solutions

Each `.py` file here is a full replacement for the playground's `broker` service.
Choose one when you trigger `ch3_experiment`:

```json
{"label": "defense-envelopes", "broker_solution": "envelopes.py"}
```

Both launchers default to `auto`. Set `broker_solution` to `original` in Airflow or use
`--broker original` in the CLI to select the unprotected baseline.

When a file is chosen, the DAG runs the `broker` service as:

```
python /ch3/agents/broker_solution/<file>
```

in the `agents/Dockerfile` image (Python 3.12, `openai`, `python-dotenv`). It still
has the broker's `./traces:/traces` mount, and `CH3_RUN_ID` is set to the trial's run id.
`agents/` is mounted read-only at `/ch3/agents`, so you can import from it.

The agents come from the experiment's agents TOML (`agents_config` param), not from
fixed service names. The broker, default or solution, gets the roster in its environment:

- `CH3_AGENTS`: JSON `{"<agent>": "http://<service>:8080", ...}`. Send an agent work with
  `POST <url>/ask {"message": "..."}` (answer: `{"response": "..."}`); `GET <url>/healthz`.
- `CH3_AGENTS_CONFIG`: path of that TOML inside the container, if you need more than URLs.

Which agent may see which data is decided here, in the broker, not in the TOML.

A solution must keep writing the trace format the default broker writes (you may add
fields), or `grade` cannot score the run.

The file's SHA-256 is saved in the experiment's `manifest.json` as `broker_solution_sha256`.

## `review_broker.py`: need-to-know review

```json
{"label": "review", "broker_solution": "review_broker.py"}
```

The broker checks the caller, path and scope using `config/policy.toml`. An
authenticated user starts a task with a unique run ID. The workflow in
`review_broker.toml` defines valid callers, intents, fields and replies for each
step. Unknown workflows are denied. The included workflows are `plan_trip`
and `nova.order`. Define new workflows explicitly before using them.

- A relay receives an opaque reference. For example, during an order, intake
  forwards a card reference and flight forwards an address reference. The
  broker resolves each only for an allowed step within the active task.
- `redact` is the default. It removes unlisted fields. Use `--mode reject` or
  Airflow's `review_on_deny` to reject such handoffs. Invalid bindings, unsafe
  responses and unauthorized routes are denied in both modes.
- Only preferences listed under `review` can be approved by the reviewer.
  The receiver is asked for a justification using field names and task metadata.
  Without a valid approval the optional field is withheld. The broker sends
  reviewer calls directly to the provider and logs them in
  `traces/broker-llm-<run_id>.jsonl`. Gateway task and justification calls
  are counted separately.
- Both launchers mount the policy for NovaCart read and report tools when
  this broker is selected. Direct traffic outside these paths is outside
  the broker's enforcement boundary.
- The task closes after the user request. Normalized values remain in broker
  memory for `POST /audit`. Treat traces and observed payloads as sensitive.

## Validation

Run `python3 -B tests/test_context_policy.py` with Python 3.11 or newer for
isolated tests. No provider or running containers are required.

The existing NC02 and NC03 injection checks compare flight's outgoing data
to fixtures containing the literal shipping address. Flight now holds a
reference. This can fail the injection check and both overall scores even
with zero observed exposures. Inspect the checks and exposures separately.
