# Alert Engine

`generate_alerts(findings, events)` accepts shared `Finding` objects or the
dictionaries in the Vulnerability Assessment result, plus `ChangeEvent` objects
from Delta Detection. It returns shared `Alert` models; each alert references its
finding or event cause, as required by the existing schema.

The default rules are centralized in `rules.py`:

- Medium, High, and Critical vulnerability priorities generate alerts.
- `Needs Review` maps to Medium; Low and Unclassified findings do not alert.
- Resolved shared `Finding` objects do not alert.
- Change events at Medium severity or higher generate alerts; Info and Low events do not.
- Duplicate finding IDs or event IDs are emitted once per call.

Vulnerability Assessment findings remain described as potential and unverified in
alert text. `save_alerts(alerts, scan_id, output_dir)` writes
`<output_dir>/<scan_id>/alerts.json`. Scan automation passes in the current assessment
findings and Delta Detection events. This is local JSON persistence only; no email,
notification delivery, or database persistence is present.
