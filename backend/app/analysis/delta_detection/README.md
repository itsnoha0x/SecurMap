# Delta Detection

`compare_scans(previous, current)` compares two `ScanResult` objects for the same
`target_id` and `organization_id`. Pass `None` for `previous` to produce a baseline
result with no change events. `save_delta_result(result, output_dir)` writes
`<output_dir>/<current_scan_id>/delta_detection.json`.

The service compares assets by `(asset_type, normalized value)`, DNS relationships
from the existing `AttributionRun`, technology observations, and potential CVE
associations in the existing vulnerability assessment result. It uses recorded
stage successes, empty results, and failures to avoid treating unavailable sources
as evidence of disappearance. Incomplete comparisons are returned with warnings.

The scan automation wrapper calls this module after loading the newest completed
same-target snapshot from the scan output directory. The comparison remains
independently callable through `compare_scans`.

The shared `EventType` enum has no vulnerability-association removal type. Delta
Detection therefore reports warnings when a previous association is absent and does
not mislabel it as an asset removal or a resolved vulnerability. The project also has
no source-freshness threshold, so unavailable or partial source information is
reported in warnings rather than emitted as `source_data_stale` events.
