# Obveri Design System Prompt — "The Black Box for AI Agents"

> Structured using the `ART DIRECTION → VISUAL IDENTITY → CONTENT STRUCTURE → INTERACTIONS` contract so every human contributor and AI coding agent builds interfaces that look and behave like one cohesive product.

## ART DIRECTION

Design Obveri interfaces like an **aviation flight recorder ("Black Box") crossed with a Swiss industrial editorial instrument panel**.

- Communicate the core promise in three seconds: **Obveri is the Black Box & safety brake for AI coding agents** (*Observe · Verify · Proceed*).
- Prioritize **clarity under stress** over decoration: when a port collides, a candidate drifts, or a hash chain breaks, the operator must spot the exact scope and blocker immediately.
- **No heavy 3D, WebGL, external font CDNs, or gratuitous scroll animations.** Every surface must load instantaneously offline on localhost and stay usable on both desktop and mobile viewports.

## VISUAL IDENTITY

- **Canvas & Surfaces**
  - Deep Obsidian Canvas: `#050708`
  - Instrument Surface: `#0c100f`
  - Elevated Card: `#111715`
  - Hairline Divider: `rgba(245, 242, 235, 0.08)`
- **Typography**
  - UI Sans: `Inter, "Noto Sans Thai", system-ui, -apple-system, "Segoe UI", sans-serif`
  - Telemetry Mono: `ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace` with `font-variant-numeric: tabular-nums` for PIDs, ports, SHA-256 digests, generations, and timestamps
- **Semantic Flight-Recorder Palette**
  - Signal Green (`#83fa78`): Verified chain, `ALLOW`, `MATCH`, `PASS`
  - Flight-Recorder Orange (`#ff8a4c`): Black Box recorder identity, `WARN`, `ACTIVE` telemetry
  - Signal Red (`#ff5a52`): `BLOCK`, `CONFLICT`, `QUARANTINED`, tampered evidence
  - Warm Paper Ink (`#f5f2eb`) & Muted Slate (`#98a39b`)
- **Geometry & Rhythm**
  - Crisp 8px–10px radii, 1px hairline borders, generous breathing room, ≥44px touch/click targets for primary controls.

## CONTENT STRUCTURE

1. **Instrument Topbar:** Brand mark + `BLACK BOX` badge + active registry path + Chain Integrity seal + Auto-refresh + `EN / ไทย` toggle.
2. **Telemetry Strip (4 KPI Cards):** Recorder integrity, Active/Blocking leases & ports, Environment readiness (`doctor`), Safety mode (`Observe & Preflight Only · No Kill`).
3. **Dual-Column Operational Grid:**
   - **Left:** Live Lease Ledger (search, state filters, copyable SHA-256 digest, inline Evidence Inspector showing observations and hash-chained audit tape).
   - **Right:** Live Admission Preflight console (`ALLOW` / `BLOCK` against real OS ports + SQLite registry) + Doctor checks + 1-click MCP Quick-Connect config.

## INTERACTIONS

- Clicking any lease reveals its full evidence record and hash-chained audit trail without leaving the page.
- Clicking any SHA-256 digest or MCP snippet copies cleanly with a brief inline confirmation.
- Running Live Preflight updates the Flight-Recorder Decision Card with exact blocker codes (`CANDIDATE_CONFLICT`, `UNKNOWN_PORT_LISTENER`, etc.) and never mutates or kills any process.
- Respect `prefers-reduced-motion: reduce` and keyboard focus visibility (`:focus-visible`).
