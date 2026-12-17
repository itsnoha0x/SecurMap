# Scan automation

`app.tasks.celery_app:celery_app` exposes the Celery application. Run one scan with
`app.tasks.scan_tasks.execute_scan.delay(target_id)`. The daily Beat entry queues
`execute_enabled_targets`, which uses `SECURMAP_ENABLED_TARGETS_LOADER` to retrieve
targets from the host application's registry. `SECURMAP_TARGET_LOADER` resolves an
individual target ID. Both settings use `package.module:function` import paths because
this repository does not yet implement target persistence or an enabled-target registry.

The synchronous `app.orchestration.scan_automation.run_automated_scan(target, ...)`
executes Discovery, enrichment, attribution, Vulnerability Assessment, Delta Detection,
and Alert Engine, then writes JSON artifacts under the configured output directory.
Previous completed snapshots are loaded from those artifacts for the same target.
No external alert delivery or Neo4j persistence is implemented by this task layer.

Start a worker and scheduler from `backend/`:

```shell
celery -A app.tasks.celery_app:celery_app worker --loglevel=INFO
celery -A app.tasks.celery_app:celery_app beat --loglevel=INFO
```
