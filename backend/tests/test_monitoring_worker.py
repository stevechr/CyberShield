from pathlib import Path

def test_monitoring_worker_defines_timestamp_before_tls_deduplication():
    lines=(Path(__file__).parents[1]/"app"/"monitoring_worker.py").read_text().splitlines()
    call=next(i for i,line in enumerate(lines) if "result=run_monitoring(asset.hostname)" in line)
    assert "now=datetime.now(timezone.utc)" in lines[call+1]
    assert any("Notification.created_at>=now-timedelta(hours=24)" in line for line in lines)
