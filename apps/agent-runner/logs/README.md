# AI2PC Telemetry & Execution Logs

This directory contains timestamped session telemetry logs generated automatically by the AI2PC Autonomous Agent Engine during each execution.

Each mission produces two synchronized log files:
- `mission_YYYY-MM-DD_HH-mm-ss.md`: Human-readable Markdown trace with tables, thoughts, token counts, latencies, scene snapshot summaries, and action traces.
- `mission_YYYY-MM-DD_HH-mm-ss.json`: Machine-readable JSON telemetry containing raw model outputs, tokens, and hardware bus traces.
